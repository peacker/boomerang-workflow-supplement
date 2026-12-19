r"""Check SAT feasibility or estimate the projected count for a saved trail.

Run from the submission folder in the SageMath environment with CLAASP and
pyapproxmc installed. A key-panel feasibility plan also needs python-sat.
Each plan references a saved search output.

  python evidence/script/count.py \
    -i 'evidence/input_configurations/counting/<search_case>.json' \
    -o '/tmp/<search_case>-count.json'
"""
from search import parse_io_args, write_json, build_validation_model, load_case, panel_keys


def main():
    args = parse_io_args(__doc__, input_help="SAT counting plan JSON",
                         output_help="raw CLAASP count JSON")
    plan, cipher, trail = load_case(args.input)
    from claasp.cipher_modules.models.sat.sat_models.sat_boomerang_quartet_model import (
        SatBoomerangQuartetModel,
    )

    if plan.get("operation") == "feasibility":
        result = SatBoomerangQuartetModel(cipher).check_feasibility_over_keys(
            trail, panel_keys(plan), workers=plan["threads"], **plan["settings"]
        )
    elif "keys" in plan:
        model = build_validation_model(cipher, trail)
        result = model.estimate_boomerang_trail_probability_over_keys(
            trail, panel_keys(plan), **plan["settings"]
        )
    else:
        result = SatBoomerangQuartetModel(cipher).count(trail, **plan["settings"])
    write_json(args.output, result)


if __name__ == "__main__":
    main()
