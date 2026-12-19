"""Measure a saved CLAASP trail or endpoint differential.

Run from the repository root with the pinned CLAASP checkout and SageMath:
  python evidence/script/measure.py -i evidence/input_configurations/measurement/CASE.json -o evidence/output/measurement/CASE.json
For new runs, set the input's evaluator to "numpy" or "cuda". The legacy
backend field remains accepted for existing CPU measurements.
"""
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from search import evidence_path, load_search_config, parse_io_args, read_json, write_json, load_case, build_validation_model, build_boomerang_model, panel_keys

def run_legacy(config_path, output_path):
    import sage.all  # Initialize Sage before importing the cipher.

    config, cipher, trail = load_case(config_path)
    model = build_validation_model(cipher, trail)
    options = {name: config[name] for name in (
        "fixed_input_bits", "exclude_returning_quartets"
    ) if name in config}
    if "keys" in config:
        result = model.validate_boomerang_trail_over_keys(
            trail, panel_keys(config), trials_per_key=config["trials_per_key"],
            seed=config["seed"], **options
        )
        runs = result["per_key"]
    else:
        if "fixed_key" in config:
            options["key"] = config["fixed_key"]
        result = getattr(model, config["method"])(
            trail, trials=config["trials"], seed=config["seed"], **options
        )
        runs = [result]
    write_json(output_path, result)
    trail_hits = sum(run["trail"]["successes"] for run in runs)
    differential_hits = sum(run["differential"]["successes"] for run in runs)
    print(f"trail={trail_hits}, differential={differential_hits} -> {output_path}")



def persist(path, value):
    pending = path.with_suffix(".tmp")
    write_json(pending, value)
    pending.replace(path)


def reference_pair(root, plan, cipher, source):
    witness = source.get("witness")
    if witness is None:
        # A registered reference arm can have zero hits in the original sample.
        search = read_json(evidence_path(root, plan["search_output"]))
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
    original_path = evidence_path(root, resume["input"])
    snapshot_path = evidence_path(root, resume["checkpoints"])
    assert sha256(original_path.read_bytes()).hexdigest() == resume["input_sha256"]
    assert sha256(snapshot_path.read_bytes()).hexdigest() == resume["checkpoints_sha256"]
    original = read_json(original_path)
    execution_fields = {"claasp_revision", "threads", "reuse_parameters", "resume"}
    assert {k: v for k, v in plan.items() if k not in execution_fields} == {
        k: v for k, v in original.items() if k not in execution_fields
    }, "The original input describes a different experiment"
    return original, read_json(snapshot_path)


def run_native(config_path, output_path):
    import sage.all  # Initialize the Linux Sage runtime before importing CLAASP.

    root = config_path.parents[2]
    plan = read_json(config_path)
    if "endpoints" in plan:
        plan, cipher = load_search_config(config_path)
        paired_path = evidence_path(root, plan["paired_with"])
        if sha256(paired_path.read_bytes()).hexdigest() != plan["paired_with_sha256"]:
            raise ValueError("Candidate measurement input changed")
        paired = read_json(paired_path)
        for field in ("mode", "shards", "trials_per_worker", "seed_start", "seed_stride"):
            if plan[field] != paired[field]:
                raise ValueError(f"Reference and candidate differ in {field}")
        for field in ("keys", "fixed_key"):
            if plan.get(field) != paired.get(field):
                raise ValueError(f"Reference and candidate differ in {field}")
        candidate_search = read_json(evidence_path(root, paired["search_output"]))
        if candidate_search["cipher"] != cipher.id:
            raise ValueError("Reference and candidate use different cipher instances")
        delta = int(plan["endpoints"]["delta"], 16)
        nabla = int(plan["endpoints"]["nabla"], 16)
        split = plan["split"]
        provenance = {"paired_with": plan["paired_with"], "endpoints": plan["endpoints"],
                      "published_source": plan["published_source"]}
    elif "search_reference" in plan:
        plan, cipher = load_search_config(config_path)
        reference = evidence_path(root, plan["search_reference"])
        assert sha256(reference.read_bytes()).hexdigest() == plan["search_reference_sha256"]
        source, = read_json(reference)["results"]
        delta, nabla = reference_pair(root, plan, cipher, source)
        split = source["selected_split"]
        provenance = {"search_reference_sha256": plan["search_reference_sha256"]}
    else:
        plan, cipher, trail = load_case(config_path)
        search_hash = sha256((evidence_path(root, plan["search_output"])).read_bytes()).hexdigest()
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
    checkpoint = output_path.with_name(output_path.stem + "-shards")
    plan_hash = sha256(config_path.read_bytes()).hexdigest()
    original, resumed = load_resume(root, plan)
    assert set(resumed) <= {str(index) for index in range(len(panel))}
    server = plan["server"]
    hostname = socket.gethostname()
    started = time.monotonic()
    evaluator = plan.get("evaluator", plan.get("backend", "native"))
    use_model_evaluator = "evaluator" in plan
    if use_model_evaluator and evaluator in ("cuda", "numpy"):
        if evaluator == "cuda" and plan["threads"] != 1:
            raise ValueError("A CUDA evaluator instance cannot share device buffers between threads")
        model = build_boomerang_model(cipher, split)
    elif evaluator == "cuda":
        from claasp.cipher_modules.models.cuda_boomerang_counter import CudaBoomerangCounter
        if plan["threads"] != 1:
            raise ValueError("A CUDA counter cannot share device buffers between threads")
        counter = CudaBoomerangCounter(cipher, batch_size=plan.get("batch_size", 1 << 20))
    elif evaluator == "native":
        from claasp.cipher_modules.models.native_boomerang_counter import NativeCounter
        counter_options = {"reuse_parameters": plan["reuse_parameters"]} if "reuse_parameters" in plan else {}
        counter = NativeCounter(cipher, **counter_options)
    else:
        raise ValueError(f"Unknown evaluator: {evaluator}")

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
            if use_model_evaluator and evaluator in ("cuda", "numpy"):
                measured = model.measure_boomerang_differential(
                    delta, nabla, trials=plan["trials_per_worker"], seed=seed,
                    fixed_key=key, evaluator=evaluator,
                    batch_size=plan.get("batch_size"),
                )
                row = measured["counter"]
                row["compile_seconds_this_run"] = measured["compile_seconds"]
                row["setup_seconds_this_run"] = measured["setup_seconds"]
                row["verification_seconds_this_run"] = measured["verification_seconds"]
            else:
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
    if evaluator == "cuda":
        compiler = records[0]["compiler"]
        summary.update(evaluator="cuda", input_configuration=plan,
                       gpu_model=compiler["gpu_model"], cuda_version=compiler["cuda_version"],
                       compiler=compiler,
                       compile_seconds=sum(row.get("compile_seconds_this_run", row["compiler"].get("quartet_compile_seconds", 0.0)) for row in records),
                       setup_seconds=sum(row.get("setup_seconds_this_run", 0.0) for row in records),
                       verification_seconds=sum(row.get("verification_seconds_this_run", 0.0) for row in records),
                       sampling_seconds=sum(row["sampling_seconds"] for row in records))
    elif evaluator == "numpy":
        summary.update(evaluator="numpy", input_configuration=plan,
                       compile_seconds=0.0,
                       setup_seconds=sum(row["setup_seconds_this_run"] for row in records),
                       verification_seconds=sum(row["verification_seconds_this_run"] for row in records),
                       sampling_seconds=sum(row["sampling_seconds"] for row in records))
    if detector:
        summary.update(number_of_keys=len(panel), block_calls_per_key=4 * plan["trials_per_worker"],
                       accepted_keys=sum(row["nondegenerate_hits"] >= plan["accept_at"]
                                         for row in records))
    if key_panel:
        summary.update(number_of_keys=len(panel), trials_per_key=plan["trials_per_worker"])
    if fixed_key is not None:
        summary["fixed_key"] = hex(fixed_key)
    persist(output_path, summary)
    # The aggregate embeds every worker record; checkpoints are only needed while running.
    for shard in checkpoint.glob("shard-*.json"):
        shard.unlink()
    if checkpoint.exists() and not any(checkpoint.iterdir()):
        checkpoint.rmdir()


if __name__ == "__main__":
    args = parse_io_args(__doc__)
    if "shards" in read_json(args.input):
        run_native(args.input, args.output)
    else:
        run_legacy(args.input, args.output)
