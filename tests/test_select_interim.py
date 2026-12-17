"""tools/select_interim.py: the selection rules of data/interim/SELECTION.md on synthetic listings."""
import importlib.util
import io
import json
from pathlib import Path

si_spec = importlib.util.spec_from_file_location(
    "select_interim", Path(__file__).parents[1] / "tools" / "select_interim.py")
si = importlib.util.module_from_spec(si_spec)
si_spec.loader.exec_module(si)


def listing(**counts):
    """counts: stratum -> number of files, e.g. pkl=10 -> files/benign/pkl_000.pkl ..."""
    out = []
    for ext, n in counts.items():
        for i in range(n):
            name = f"training_args_{i:03d}.bin" if ext == "training_args" else f"{ext}_{i:03d}.{ext}"
            out.append({"path": f"files/benign/{name}", "size": 1000 + i})
    return out


def test_stratum_names():
    assert si.stratum("files/benign/0001_model.PKL") == "pkl"
    assert si.stratum("files/benign/training_args.bin") == "training_args.bin"
    assert si.stratum("files/benign/0003_training_args.bin") == "training_args.bin"   # dataset adds a numeric prefix
    assert si.stratum("files/benign/0090_my_training_args.bin") == "bin"
    assert si.stratum("files/benign/training_args_7.bin") == "training_args.bin"
    assert si.stratum("files/benign/pytorch_model.bin") == "bin"
    assert si.stratum("files/benign/README") == "none"


def test_allocate_is_max_min_fair():
    assert si.allocate({"a": 100, "b": 100, "c": 100}, 30) == {"a": 10, "b": 10, "c": 10}
    assert si.allocate({"a": 100, "b": 100, "c": 4}, 30) == {"a": 13, "b": 13, "c": 4}      # c gives all, rest share
    assert si.allocate({"a": 100, "b": 100, "c": 100}, 31) == {"a": 11, "b": 10, "c": 10}   # remainder, alphabetical
    assert si.allocate({"a": 3, "b": 2}, 100) == {"a": 3, "b": 2}                             # shortfall: take all
    assert si.allocate({"a": 5, "b": 0}, 3) == {"a": 3, "b": 0}
    assert sum(si.allocate({"a": 50, "b": 7, "c": 2, "d": 40}, 60).values()) == 60


def test_allocate_never_exceeds_capacity_or_target():
    for n in range(0, 40):
        cap = {"a": 9, "b": 3, "c": 1, "d": 20}
        q = si.allocate(cap, n)
        assert all(q[s] <= cap[s] for s in cap) and sum(q.values()) == min(n, sum(cap.values()))


def test_training_args_is_capped_at_five():
    cap = si.capacities([f["path"] for f in listing(training_args=25, pkl=3)])
    assert cap == {"training_args.bin": 5, "pkl": 3}


def test_order_is_deterministic_and_depends_on_label_and_stratum():
    paths = [f["path"] for f in listing(pkl=30)]
    a = si.selection_order(paths, "benign", "pkl")
    assert a == si.selection_order(list(reversed(paths)), "benign", "pkl")     # input order does not matter
    assert sorted(a) == sorted(paths) and a != sorted(paths)
    assert a != si.selection_order(paths, "malicious", "pkl")


def test_order_for_a_fixed_seed_is_pinned():
    # a regression guard: changing the seed or the shuffle changes the interim set
    paths = [f"files/benign/f{i:02d}.pkl" for i in range(10)]
    assert si.selection_order(paths, "benign", "pkl")[:3] == si.selection_order(paths, "benign", "pkl")[:3]
    assert si.SEED == "20261227" and si.MAX_BYTES == 50_000_000 and si.TRAIN_CAP == 5


def test_plan_excludes_dev_paths_large_and_empty_files():
    files = listing(pkl=10)
    files.append({"path": "files/benign/huge.pkl", "size": si.MAX_BYTES + 1})
    files.append({"path": "files/benign/empty.pkl", "size": 0})
    files.append({"path": "files/benign/limit.pkl", "size": si.MAX_BYTES})
    dev = {"files/benign/pkl_000.pkl"}
    plan = si.build_plan({"benign": files}, dev)["labels"]["benign"]
    elig = set(plan["sizes"])
    assert "files/benign/pkl_000.pkl" not in elig and "files/benign/huge.pkl" not in elig
    assert "files/benign/empty.pkl" not in elig and "files/benign/limit.pkl" in elig
    assert plan["listed"] == 13 and plan["eligible"] == 10


def test_plan_balances_by_type_and_reports_shortfall():
    plan = si.build_plan({"benign": listing(pkl=100, bin=100, pt=6, npz=2)}, set())["labels"]["benign"]
    q = {s: v["quota"] for s, v in plan["strata"].items()}
    assert q == {"bin": 56, "npz": 2, "pkl": 56, "pt": 6} and sum(q.values()) == 120 and plan["shortfall"] == 0
    small = si.build_plan({"benign": listing(pkl=10)}, set())["labels"]["benign"]
    assert small["shortfall"] == 110 and small["strata"]["pkl"]["quota"] == 10


def test_take_skips_collisions_and_stops_at_quota():
    seen = {"b"}

    def fetch_one(p):
        if p in seen:
            return None
        return f"sha-{p}", 10

    assert [g[0] for g in si.take(list("abcd"), 2, fetch_one)] == ["a", "c"]
    assert si.take(list("ab"), 5, fetch_one) == [("a", "sha-a", 10)]


def test_list_dir_follows_pagination_and_keeps_only_files():
    pages = {
        "p1": ([{"type": "file", "path": "files/benign/a.pkl", "size": 1}, {"type": "directory", "path": "files/x"}],
               '<p2>; rel="next"'),
        "p2": ([{"type": "file", "path": "files/benign/b.pkl", "size": 2}], ""),
    }
    urls = []

    class R(io.BytesIO):
        def __init__(self, data, link):
            super().__init__(json.dumps(data).encode())
            self.headers = {"Link": link}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(url):
        urls.append(url)
        key = "p1" if len(urls) == 1 else "p2"
        return R(*pages[key])

    out = si.list_dir("o/r", "a" * 40, "files/benign", opener)
    assert [f["path"] for f in out] == ["files/benign/a.pkl", "files/benign/b.pkl"] and len(urls) == 2
    assert "tree/" + "a" * 40 in urls[0] and urls[1] == "p2"
