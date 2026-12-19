"""Search one configured boomerang trail with CLAASP.

Run from the repository root with the pinned CLAASP checkout:
  python evidence/script/search.py -i evidence/input_configurations/search/CASE.json -o evidence/output/search/CASE.json
"""
import argparse
import json
from hashlib import sha256
from importlib import import_module
from pathlib import Path


def parse_io_args(description, *, input_help="input configuration JSON", output_help="output JSON",
                  multiple_inputs=False):
    parser = argparse.ArgumentParser(
        description=description, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    options = {"action": "append"} if multiple_inputs else {}
    parser.add_argument("-i", "--input", required=True, type=Path, help=input_help, **options)
    parser.add_argument("-o", "--output", required=True, type=Path, help=output_help)
    return parser.parse_args()


def read_json(path):
    return json.loads(path.read_text())


def evidence_path(root, recorded_path):
    """Resolve paths stored in the original input and checkpoint JSONs."""
    stage, role, name = Path(recorded_path).parts
    if role == "references":
        return root / "input_configurations" / "references" / name
    if role == "checkpoints":
        return root / "output" / "checkpoints" / name
    folder = {"inputs": "input_configurations", "outputs": "output"}[role]
    return root / folder / stage / name


def load_search_config(path):
    import sage.all  # Initialize Sage before importing CLAASP ciphers.

    config = read_json(path)
    module, name = config["cipher"].split(":")
    constructor = getattr(import_module(module), name)
    if config.get("variant") == "hight_no_final":
        class HightWithoutFinal(constructor):
            """Keep the initial whitening and omit the final transformation."""

            def final_transformation(self, plaintext_list, whitening_key_list):
                return plaintext_list

        constructor = HightWithoutFinal
    return config, constructor(**config["constructor_arguments"])


def replay_fixed_values(path, config, cipher):
    """Translate separately recorded replay endpoints into CLAASP constraints."""
    if not {"endpoint_reference", "endpoint_search_output", "witness_reference"} & config.keys():
        return None

    from claasp.cipher_modules.models.utils import set_fixed_variables
    from claasp.name_mappings import CIPHER_OUTPUT, INPUT_PLAINTEXT

    root = path.parents[2]
    output = next(component.id for component in reversed(cipher.all_components())
                  if component.type == CIPHER_OUTPUT)
    witness = None
    if "witness_reference" in config:
        witness_path = evidence_path(root, config["witness_reference"])
        if sha256(witness_path.read_bytes()).hexdigest() != config["witness_reference_sha256"]:
            raise ValueError("Witness measurement output changed")
        measured = read_json(witness_path)
        if measured["cipher"] != cipher.id:
            raise ValueError("Witness uses another cipher instance")
        witness = measured["per_worker"][config["witness_worker_index"]]["witness"]
        if witness is None:
            raise ValueError("Selected worker has no successful quartet")
        if int(witness["parameters"]["key"], 16) != config.get("fixed_parameters", {}).get("key"):
            raise ValueError("Search key differs from the witnessed key")
        plaintexts = [int(value, 16) for value in witness["plaintexts"]]
        ciphertexts = [int(value, 16) for value in witness["ciphertexts"]]
        if (plaintexts[0] ^ plaintexts[1] != plaintexts[2] ^ plaintexts[3]
                or ciphertexts[0] ^ ciphertexts[2] != ciphertexts[1] ^ ciphertexts[3]):
            raise ValueError("Witness is not a boomerang quartet")
        endpoint = {"delta": hex(plaintexts[0] ^ plaintexts[1]),
                    "nabla": hex(ciphertexts[0] ^ ciphertexts[2])}
    elif "endpoint_search_output" in config:
        source = read_json(evidence_path(root, config["endpoint_search_output"]))
        if source["status"] != "SATISFIABLE" or source["cipher"] != cipher.id:
            raise ValueError("Endpoint source must be a solved trail for the configured cipher")
        values = source["components_values"]
        endpoint = {"delta": values[f"upper_{INPUT_PLAINTEXT}"]["value"],
                    "nabla": values[f"lower_{output}"]["value"]}
    else:
        reference = read_json(evidence_path(root, config["endpoint_reference"]))
        endpoint = reference[config["endpoint_case"]]
    width = cipher.inputs_bit_size[cipher.inputs.index(INPUT_PLAINTEXT)]
    fixed = [
        set_fixed_variables(component, "equal", list(range(bits)),
                            [int(bit) for bit in f"{int(value, 16):0{bits}b}"])
        for component, bits, value in (
            (f"upper_{INPUT_PLAINTEXT}", width, endpoint["delta"]),
            (f"lower_{output}", cipher.output_bit_size, endpoint["nabla"]),
        )
    ]
    if witness is not None:
        configured_mask = config.get("witness_plaintext_fixed_mask", (1 << width) - 1)
        mask = int(configured_mask, 0) if isinstance(configured_mask, str) else int(configured_mask)
        if not 0 < mask < 1 << width:
            raise ValueError("Witness plaintext mask must select bits within the state")
        positions = [position for position in range(width)
                     if (mask >> (width - position - 1)) & 1]
        plaintext_bits = f"{plaintexts[0]:0{width}b}"
        fixed.append(set_fixed_variables(
            f"quartet_0_{INPUT_PLAINTEXT}", "equal", positions,
            [int(plaintext_bits[position]) for position in positions],
        ))
    return fixed


def build_boomerang_model(cipher, split, **options):
    from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import (
        MznHadipourBoomerangModel,
    )

    top, middle, bottom = split
    return MznHadipourBoomerangModel(cipher, {
        "top_part_number_of_rounds": top,
        "middle_part_number_of_rounds": middle,
        "bottom_part_number_of_rounds": bottom,
    }, **options)


def write_json(path, result):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2, default=str) + "\n")


"""Load the cipher and selected trail for a validation plan."""
from pathlib import Path



def load_case(config_path):
    config_path = Path(config_path)
    root = config_path.parents[2]
    plan = read_json(config_path)
    output = evidence_path(root, plan["search_output"])
    _, cipher = load_search_config(root / "input_configurations" / "search" / output.name)
    trail = read_json(output)
    if trail["status"] != "SATISFIABLE" or trail["cipher"] != cipher.id:
        raise ValueError("Expected a solved trail for the cipher in the search input")
    return plan, cipher, trail


def build_validation_model(cipher, trail):
    split = trail["boomerang_structure"]
    return build_boomerang_model(
        cipher, [split[f"{part}_part_number_of_rounds"] for part in ("top", "middle", "bottom")]
    )


def panel_keys(plan):
    return [int(key, 0) for key in plan["keys"]]



def main():
    args = parse_io_args(__doc__)
    plan, cipher = load_search_config(args.input)
    optimize_split = plan.get("optimize_round_split", False)
    options = {
        "solver_name": plan["solver"],
        "timeout_in_seconds": plan["time_limit_seconds"],
    }
    if optimize_split:
        model = build_boomerang_model(cipher, (0, cipher.number_of_rounds, 0))
        options["optimize_round_split"] = True
    else:
        model_options = {
            "middle_model": plan.get("middle_model", "local"),
            "exclude_returning_quartets": plan.get("exclude_returning_quartets", False),
            "fixed_parameters": plan.get("fixed_parameters"),
        }
        model = build_boomerang_model(cipher, plan["split"], **model_options)
        options["fixed_values"] = replay_fixed_values(args.input, plan, cipher)
        options["processes"] = plan.get("threads")
    method = plan.get("search_method", "find_lowest_weight_boomerang_trail")
    write_json(args.output, getattr(model, method)(**options))


if __name__ == "__main__":
    main()
