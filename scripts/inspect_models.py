import os
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

import sys
import joblib
from pathlib import Path

base = Path("models/downloaded models")
print("Python version:", sys.version, flush=True)

print("\n--- forensic_bundle_v2.joblib ---", flush=True)
try:
    bundle = joblib.load(base / "forensic_bundle_v2.joblib")
    print("Bundle type:", type(bundle), flush=True)
    if isinstance(bundle, dict):
        for k, v in bundle.items():
            print(f"  Key: {k} -> Type: {type(v)}", flush=True)
            if hasattr(v, "feature_names_in_"):
                print(f"    feature_names_in_: {list(v.feature_names_in_)}", flush=True)
    elif hasattr(bundle, "feature_names_in_"):
        print(f"  feature_names_in_: {list(bundle.feature_names_in_)}", flush=True)
except Exception as e:
    print("Error loading bundle:", e, flush=True)

print("\n--- isolation_forest.joblib ---", flush=True)
try:
    ifo = joblib.load(base / "isolation_forest.joblib")
    print("IsolationForest type:", type(ifo), flush=True)
    if hasattr(ifo, "feature_names_in_"):
        print(f"  feature_names_in_: {list(ifo.feature_names_in_)}", flush=True)
    if hasattr(ifo, "offset_"):
        print(f"  offset_: {ifo.offset_}", flush=True)
except Exception as e:
    print("Error loading isolation_forest:", e, flush=True)

print("\n--- forensic_gcn_2layer.pt ---", flush=True)
try:
    import torch
    print("Torch installed:", torch.__version__, flush=True)
    pt = torch.load(base / "forensic_gcn_2layer.pt", map_location="cpu", weights_only=False)
    print("Type of pt:", type(pt), flush=True)
    if isinstance(pt, dict):
        for k, v in pt.items():
            if hasattr(v, "shape"):
                print(f"  {k}: shape {v.shape}", flush=True)
            else:
                print(f"  {k}: {type(v)}", flush=True)
    else:
        print("Object:", pt, flush=True)
except ImportError:
    print("Torch is NOT installed in current Python env.", flush=True)
    # Check if we can inspect pt with zipfile or pickle
    try:
        import zipfile
        with zipfile.ZipFile(base / "forensic_gcn_2layer.pt", "r") as z:
            print("PT zip contents:", z.namelist(), flush=True)
    except Exception as e:
        print("Not a zipfile:", e, flush=True)
except Exception as e:
    print("Error loading pt:", e, flush=True)

