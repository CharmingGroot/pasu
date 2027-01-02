"""The check for a wrong attribution, apart from everything that needs a
sandbox: it is tested where nothing is installed."""


def crossed(recorded, expected):
    """The guards that hold a destination meant for another sandbox, and the
    guards that lack their own. `expected` gives each guard's own marker."""
    wrong, missing = [], []
    for guard, own in expected.items():
        seen = recorded[guard]["destinations"]
        if own not in seen:
            missing.append(guard)
        if any(other in seen for name, other in expected.items() if name != guard):
            wrong.append(guard)
    return {"wrongly_attributed": wrong, "missing": missing}
