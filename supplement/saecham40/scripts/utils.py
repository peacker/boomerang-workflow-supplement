"""Shared command line, JSON, and cipher setup helpers."""
import argparse
import json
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
    if not {"endpoint_reference", "endpoint_search_output"} & config.keys():
        return None

    from claasp.cipher_modules.models.utils import set_fixed_variables
    from claasp.name_mappings import CIPHER_OUTPUT, INPUT_PLAINTEXT

    root = path.parents[2]
    output = next(component.id for component in reversed(cipher.all_components())
                  if component.type == CIPHER_OUTPUT)
    if "endpoint_search_output" in config:
        source = read_json(root / config["endpoint_search_output"])
        if source["status"] != "SATISFIABLE" or source["cipher"] != cipher.id:
            raise ValueError("Endpoint source must be a solved trail for the configured cipher")
        values = source["components_values"]
        endpoint = {"delta": values[f"upper_{INPUT_PLAINTEXT}"]["value"],
                    "nabla": values[f"lower_{output}"]["value"]}
    else:
        reference = read_json(root / config["endpoint_reference"])
        endpoint = reference[config["endpoint_case"]]
    width = cipher.inputs_bit_size[cipher.inputs.index(INPUT_PLAINTEXT)]
    return [
        set_fixed_variables(component, "equal", list(range(bits)),
                            [int(bit) for bit in f"{int(value, 16):0{bits}b}"])
        for component, bits, value in (
            (f"upper_{INPUT_PLAINTEXT}", width, endpoint["delta"]),
            (f"lower_{output}", cipher.output_bit_size, endpoint["nabla"]),
        )
    ]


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
