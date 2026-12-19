"""Load the cipher and selected trail for a validation plan."""
from pathlib import Path

from utils import build_boomerang_model, load_search_config, read_json


def load_case(config_path):
    config_path = Path(config_path)
    root = config_path.parents[2]
    plan = read_json(config_path)
    output = root / plan["search_output"]
    _, cipher = load_search_config(root / "search" / "inputs" / output.name)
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
