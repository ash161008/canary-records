"""Checks: the customer rows the Workspace screen shows.

The screen says "one of these is fake" over rows from the real file. The rows
are record data, so they need the admin token, and nothing in them says which
one is the decoy: that is asked for separately, from the decoy map.
"""

import csv

import pytest
from fastapi.testclient import TestClient

from backend import config, database, seeder
from scripts import generate_workspace as generator

ADMIN = {"X-Admin-Token": "rows-token"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(config, "ADMIN_TOKEN", "rows-token")
    generator.generate(config.WORKSPACE_DIR)
    database.init_app_db()
    from backend.main import app

    with TestClient(app) as test_client:
        yield test_client


def customers_on_disk():
    path = config.WORKSPACE_DIR / "customers" / "customer_contacts.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def decoy_rows():
    return {
        canary.record_ref
        for canary in seeder.list_registered_canaries()
        if canary.canary_type == "customer"
    }


def test_the_rows_need_the_admin_token(client):
    seeder.seed()

    assert client.get("/api/workspace/rows").status_code == 401
    assert client.get("/api/workspace/rows", headers=ADMIN).status_code == 200


def test_the_rows_are_consecutive_rows_of_the_real_file(client):
    seeder.seed()
    shown = client.get("/api/workspace/rows", headers=ADMIN).json()["rows"]
    on_disk = customers_on_disk()

    assert len(shown) == 11
    first = shown[0]["row"]
    for offset, row in enumerate(shown):
        assert row["row"] == first + offset
        assert row["name"] == on_disk[row["row"] - 1]["name"]
        assert row["address"] == on_disk[row["row"] - 1]["address"]


def test_exactly_one_row_is_a_decoy_and_nothing_says_which(client):
    seeder.seed()
    shown = client.get("/api/workspace/rows", headers=ADMIN).json()["rows"]

    assert sum(f"row {row['row']}" in decoy_rows() for row in shown) == 1
    # Every row carries the same three fields, so none of them stands out.
    assert {tuple(row) for row in shown} == {("row", "name", "address")}


def test_the_planted_counts_add_up_to_every_decoy(client):
    seeder.seed()
    planted = client.get("/api/workspace/rows", headers=ADMIN).json()["planted"]

    counts = {item["canary_type"]: (item["decoys"], item["records"]) for item in planted}
    assert counts == {
        "customer": (15, 215),
        "salary": (3, 28),
        "trade_secret": (1, None),
        "credential": (1, None),
    }


def test_an_unseeded_workspace_shows_real_rows_and_no_decoys(client):
    payload = client.get("/api/workspace/rows", headers=ADMIN).json()

    assert payload["planted"] == []
    assert [row["name"] for row in payload["rows"]] == [
        row["name"] for row in customers_on_disk()[:11]
    ]


def test_decoys_missing_from_their_file_do_not_break_the_rows(client):
    seeder.seed()
    generator.generate(config.WORKSPACE_DIR)  # writes the files without them

    response = client.get("/api/workspace/rows", headers=ADMIN)

    assert response.status_code == 200
    assert len(response.json()["rows"]) == 11
