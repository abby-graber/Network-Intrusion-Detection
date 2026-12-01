import pandas as pd

def load_conn_log(filepath):
    with open(filepath, "r") as f:
        lines = f.readlines()

    fields = None
    rows = []

    for line in lines:
        if line.startswith("#fields"):
            fields = line.strip().split("\t")[1:]
        elif not line.startswith("#"):
            rows.append(line.strip().split("\t"))

    if fields is None:
        raise ValueError(f"Could not locate #fields in {filepath}")

    return pd.DataFrame(rows, columns=fields)