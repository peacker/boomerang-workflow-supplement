"""Replay a registered endpoint holdout or fixed-key detector on a Linux server.

Run with -i PLAN -o OUTPUT.json. Individual seed results are checkpointed in
a sibling OUTPUT-shards directory. Set PYTHONPATH to the pinned CLAASP checkout.
For example, run from this detector folder with SageMath:

  sage -python scripts/native_measure.py \
    -i 'measurement/inputs/<case>.json' -o '/tmp/<case>.json'

A resume plan can reuse completed shards from an earlier CLAASP revision.
It pins the original input and checkpoint snapshot by SHA-256.
"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import socket
import time

from utils import load_search_config, parse_io_args, read_json, write_json
from validation_case import load_case


def persist(path, value):
    pending = path.with_suffix(".tmp")
    write_json(pending, value)
    pending.replace(path)


def reference_pair(root, plan, cipher, source):
    witness = source.get("witness")
    if witness is None:
        # A registered reference arm can have zero hits in the original sample.
        search = read_json(root / plan["search_output"])
        assert search["status"] == "SATISFIABLE" and search["cipher"] == cipher.id
        components = search["components_values"]
        output, = (value for name, value in components.items() if name.startswith("lower_cipher_output"))
        delta, nabla = (int(source["endpoints"][field], 16) for field in ("delta", "nabla"))
        assert int(components["upper_plaintext"]["value"], 16) == delta
        assert int(output["value"], 16) == nabla
        return delta, nabla

    vectors = [[int(value, 16) for value in row] for row in witness["inputs"]]
    ciphertexts = [int(value, 16) for value in witness["outputs"]]
    assert [cipher.evaluate(row) for row in vectors] == ciphertexts
    keys = [row[cipher.inputs.index("key")] for row in vectors]
    plaintexts = [row[cipher.inputs.index("plaintext")] for row in vectors]
    delta, nabla = (int(witness[field], 16) for field in ("delta", "nabla"))
    assert len(set(keys)) == 1 and len(set(plaintexts)) == 4
    assert plaintexts[0] ^ plaintexts[1] == plaintexts[2] ^ plaintexts[3] == delta
    assert ciphertexts[0] ^ ciphertexts[2] == ciphertexts[1] ^ ciphertexts[3] == nabla
    return delta, nabla


def load_resume(root, plan):
    if "resume" not in plan:
        return None, {}

    resume = plan["resume"]
    original_path = root / resume["input"]
    snapshot_path = root / resume["checkpoints"]
    assert sha256(original_path.read_bytes()).hexdigest() == resume["input_sha256"]
    assert sha256(snapshot_path.read_bytes()).hexdigest() == resume["checkpoints_sha256"]
    original = read_json(original_path)
    execution_fields = {"claasp_revision", "threads", "reuse_parameters", "resume"}
    assert {k: v for k, v in plan.items() if k not in execution_fields} == {
        k: v for k, v in original.items() if k not in execution_fields
    }, "The original input describes a different experiment"
    return original, read_json(snapshot_path)


def main():
    args = parse_io_args(__doc__)
    import sage.all  # Initialize the Linux Sage runtime before importing CLAASP.

    root = args.input.parents[2]
    plan = read_json(args.input)
    if "search_reference" in plan:
        plan, cipher = load_search_config(args.input)
        reference = root / plan["search_reference"]
        assert sha256(reference.read_bytes()).hexdigest() == plan["search_reference_sha256"]
        source, = read_json(reference)["results"]
        delta, nabla = reference_pair(root, plan, cipher, source)
        split = source["selected_split"]
        provenance = {"search_reference_sha256": plan["search_reference_sha256"]}
    else:
        plan, cipher, trail = load_case(args.input)
        search_hash = sha256((root / plan["search_output"]).read_bytes()).hexdigest()
        assert search_hash == plan["search_output_sha256"]
        components = trail["components_values"]
        lower_output, = (value for name, value in components.items()
                         if name.startswith("lower_cipher_output"))
        delta = int(components["upper_plaintext"]["value"], 16)
        nabla = int(lower_output["value"], 16)
        split = list(trail["boomerang_structure"].values())
        provenance = {"search_output_sha256": search_hash,
                      "input_pair_difference": delta, "output_cross_pair_difference": nabla}

    mode = plan["mode"]
    assert mode in ("uniform_keys", "fixed_key_holdout", "fixed_key_detector", "fixed_key_panel")
    detector = mode == "fixed_key_detector"
    key_panel = mode == "fixed_key_panel"
    fixed_key = int(plan["fixed_key"], 16) if mode == "fixed_key_holdout" else None
    panel = [int(key, 16) for key in plan["keys"]] if detector or key_panel else [fixed_key] * plan["shards"]
    if key_panel:
        assert len(panel) == len(set(panel))
    assert 0 < plan["threads"] <= len(panel)
    checkpoint = args.output.with_name(args.output.stem + "-shards")
    plan_hash = sha256(args.input.read_bytes()).hexdigest()
    original, resumed = load_resume(root, plan)
    assert set(resumed) <= {str(index) for index in range(len(panel))}
    server = plan["server"]
    hostname = socket.gethostname()
    started = time.monotonic()
    backend = plan.get("backend", "native")
    if backend == "cuda":
        from claasp.cipher_modules.models.cuda_boomerang_counter import CudaBoomerangCounter
        counter = CudaBoomerangCounter(cipher, batch_size=plan.get("batch_size", 1 << 20))
    elif backend == "native":
        from claasp.cipher_modules.models.native_boomerang_counter import NativeCounter
        counter_options = {"reuse_parameters": plan["reuse_parameters"]} if "reuse_parameters" in plan else {}
        counter = NativeCounter(cipher, **counter_options)
    else:
        raise ValueError(f"Unknown evaluator backend: {backend}")

    def run(job):
        index, key = job
        path = checkpoint / f"shard-{index:03d}.json"
        seed = plan["seed_start"] + plan["seed_stride"] * index
        expected_hash = plan_hash
        revision = plan["claasp_revision"]
        if str(index) in resumed:
            assert not path.exists(), "A shard is present in two checkpoint sources"
            row = resumed[str(index)]
            expected_hash = plan["resume"]["input_sha256"]
            revision = original["claasp_revision"]
        elif path.exists():
            row = read_json(path)
        else:
            parameters = {} if key is None else {"key": key}
            row = counter.count(delta, nabla, trials=plan["trials_per_worker"],
                                seed=seed, fixed_parameters=parameters)
            row.update(plan_sha256=plan_hash, claasp_revision=revision, server=server,
                       hostname=hostname, threads=1)
            persist(path, row)
        assert row["plan_sha256"] == expected_hash
        assert row.get("claasp_revision", revision) == revision
        assert row["cipher"] == cipher.id and row["server"] == server
        assert row["trials"] == plan["trials_per_worker"] and row["seed"] == seed
        assert row["fixed_parameters"] == ({} if key is None else {"key": hex(key)})
        assert row["full_hits"] == row["nondegenerate_hits"] + row["returning_hits"]
        return {**row, "claasp_revision": revision}

    with ThreadPoolExecutor(max_workers=plan["threads"]) as pool:
        records = list(pool.map(run, enumerate(panel)))
    trials = sum(row["trials"] for row in records)
    hits = sum(row["nondegenerate_hits"] for row in records)
    full_hits = sum(row["full_hits"] for row in records)
    summary = dict(cipher=cipher.id, split=split, **provenance,
                   plan_sha256=plan_hash, server=server, hostname=hostname,
                   threads=plan["threads"], elapsed_seconds=time.monotonic() - started,
                   claasp_revision=plan["claasp_revision"], reused_shards=len(resumed),
                   trials=trials, nondegenerate_hits=hits, probability=hits / trials,
                   full_hits=full_hits, full_probability=full_hits / trials,
                   per_worker=records)
    if backend == "cuda":
        summary.update(backend="cuda", input_configuration=plan,
                       gpu_model=counter.gpu_model, cuda_version=counter.cuda_version,
                       compiler=counter.metadata)
    if detector:
        summary.update(number_of_keys=len(panel), block_calls_per_key=4 * plan["trials_per_worker"],
                       accepted_keys=sum(row["nondegenerate_hits"] >= plan["accept_at"]
                                         for row in records))
    if key_panel:
        summary.update(number_of_keys=len(panel), trials_per_key=plan["trials_per_worker"])
    if fixed_key is not None:
        summary["fixed_key"] = hex(fixed_key)
    persist(args.output, summary)


if __name__ == "__main__":
    main()
