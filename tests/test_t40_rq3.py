"""TASK 40: ba mức chọn chính sách và bỏ-một-hạt-giống (ví dụ giả định của báo cáo v8, mục "Đại lượng cần đo")."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import t40_rq3 as T  # noqa: E402


def table(f):
    return {(t, s, p): f(t, s, p) for t in T.TOPO for s in T.SEED for p in ("a", "b")}


def test_chon_theo_hat_giong_khong_phai_theo_topology():
    v = table(lambda t, s, p: float((s == 1) == (p == "a")))   # (1,0) và (0,1)
    x = T.levels(v, ("a", "b"))
    assert (x["L_chung"], x["L_topo"], x["L_bien_the"]) == (0.5, 0.5, 1.0)
    assert T.loso(v, ("a", "b"))["L_topo"] == 0.0                 # chọn trên seed này thì sai trên seed kia


def test_topology_khac_nhau_that_thi_bo_mot_hat_giong_van_thay():
    v = table(lambda t, s, p: float((t in ("t01", "t02")) == (p == "a")))
    x, o = T.levels(v, ("a", "b")), T.loso(v, ("a", "b"))
    assert (x["L_chung"], x["L_topo"]) == (0.5, 1.0)
    assert (o["L_chung"], o["L_topo"], o["diff"]) == (0.5, 1.0, 0.5)
