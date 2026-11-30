"""Admin audit read (plan 3 Task 10): filtered keyset pages, never values."""

import pytest

from tests.admin_conftest import admin_stack, bearer

pytestmark = pytest.mark.usefixtures("pg_db")

__all__ = ["admin_stack"]

SENTINEL = "cu-test-audit-sentinel-x7"


async def test_audit_filters_and_pagination(admin_stack) -> None:
    async with admin_stack() as (client, maker, h):
        csrf = await h["login"](client)
        hdr = {"x-csrf-token": csrf}
        # >50 write rows: 60 creates
        for i in range(60):
            r = await client.post("/api/admin/items", headers=hdr,
                                  json={"name": f"ad-{i:03d}", "notes": "", "fields": [
                                      {"name": "K", "secret": True, "value": SENTINEL}]})
            assert r.status_code == 201, r.text
        r = await client.get("/api/admin/audit?action=create&limit=50")
        assert r.status_code == 200
        page1 = r.json()
        assert len(page1["items"]) == 50 and page1["next_cursor"]
        r = await client.get(
            f"/api/admin/audit?action=create&limit=50&cursor={page1['next_cursor']}")
        page2 = r.json()
        assert len(page2["items"]) == 10
        ids1 = {x["id"] for x in page1["items"]}
        assert not ids1 & {x["id"] for x in page2["items"]}
        # item filter
        r = await client.get("/api/admin/audit?item=ad-000")
        rows = r.json()["items"]
        assert rows and all(x["item_name"] == "ad-000" for x in rows)
        # actor filter (session uuid)
        actor = rows[0]["actor_id"]
        r = await client.get(f"/api/admin/audit?actor={actor}&action=create")
        assert all(x["actor_id"] == actor for x in r.json()["items"])
        # foreign cursor (different principal) → 422
        client.cookies.clear()  # cookie+bearer together is a pinned 401
        co = await h["mint_co"]()
        r = await client.get(
            f"/api/admin/audit?cursor={page1['next_cursor']}", headers=bearer(co))
        assert r.status_code == 422


async def test_audit_desc_walks_newest_first_without_overlap_or_gaps(admin_stack) -> None:
    """rev 49: ``order=desc`` starts at the newest row and pages backwards with
    the same cursor shape; ascending stays the default and both orders cover
    the same rows."""
    async with admin_stack() as (client, maker, h):
        csrf = await h["login"](client)
        hdr = {"x-csrf-token": csrf}
        for i in range(7):
            r = await client.post("/api/admin/items", headers=hdr,
                                  json={"name": f"desc-{i}", "notes": "", "fields": []})
            assert r.status_code == 201, r.text
        r = await client.get("/api/admin/audit?action=create&order=desc&limit=4")
        assert r.status_code == 200, r.text
        page1 = r.json()
        names1 = [x["item_name"] for x in page1["items"]]
        assert names1[0] == "desc-6" and len(names1) == 4 and page1["next_cursor"]
        assert names1 == sorted(names1, reverse=True)  # newest first within the page
        r = await client.get(
            f"/api/admin/audit?action=create&order=desc&limit=4&cursor={page1['next_cursor']}")
        page2 = r.json()
        names2 = [x["item_name"] for x in page2["items"]]
        assert len(names2) == 3 and not page2["next_cursor"]
        assert not set(names1) & set(names2)
        # the direction rides in the cursor: replaying it without `order`
        # keeps paging backwards, and the opposite order is a 422 — never a
        # silently wrong page
        r = await client.get(
            f"/api/admin/audit?action=create&limit=4&cursor={page1['next_cursor']}")
        assert r.status_code == 200 and [x["item_name"] for x in r.json()["items"]] == names2
        r = await client.get(
            f"/api/admin/audit?action=create&order=asc&limit=4&cursor={page1['next_cursor']}")
        assert r.status_code == 422 and r.json()["code"] == "invalid"
        # desc and asc are the same set: page 1 (newest 4) then page 2 (older 3), reversed
        r = await client.get("/api/admin/audit?action=create&limit=100")
        asc = [x["item_name"] for x in r.json()["items"]]
        assert asc == (names1 + names2)[::-1]
        # an invalid order is refused with the closed code, not a 500
        r = await client.get("/api/admin/audit?order=sideways")
        assert r.status_code == 422 and r.json()["code"] == "invalid"


async def test_write_audit_names_the_changed_fields(admin_stack) -> None:
    """rev 50: the write audit detail names the fields written/changed — names,
    never values — so the item history can say WHAT changed."""
    async with admin_stack() as (client, maker, h):
        csrf = await h["login"](client)
        hdr = {"x-csrf-token": csrf}
        r = await client.post("/api/admin/items", headers=hdr,
                              json={"name": "hist", "notes": "", "fields": [
                                  {"name": "TOKEN", "secret": True, "value": SENTINEL},
                                  {"name": "REGION", "secret": False, "value": "eu"}]})
        assert r.status_code == 201, r.text
        r = await client.get("/api/admin/audit?item=hist&action=create")
        created = r.json()["items"][0]
        assert sorted(created["detail"]["fields"]) == ["REGION", "TOKEN"]
        assert SENTINEL not in r.text
        # change only REGION: the put names exactly that field, not the kept one
        r = await client.put("/api/admin/items/hist", headers={**hdr, "if-match": '"1"'},
                             json={"notes": "", "fields": [
                                 {"name": "TOKEN", "secret": True},
                                 {"name": "REGION", "secret": False, "value": "eu-west"}]})
        assert r.status_code == 200, r.text
        r = await client.get("/api/admin/audit?item=hist&action=put")
        put = r.json()["items"][0]
        assert put["detail"]["fields"] == ["REGION"]
        # a no-op write names nothing (the revision still moves, as designed)
        r = await client.put("/api/admin/items/hist", headers={**hdr, "if-match": '"2"'},
                             json={"notes": "", "fields": [
                                 {"name": "TOKEN", "secret": True},
                                 {"name": "REGION", "secret": False, "value": "eu-west"}]})
        assert r.status_code == 200, r.text
        r = await client.get("/api/admin/audit?item=hist&action=put&order=desc")
        noop = r.json()["items"][0]
        assert noop["detail"]["fields"] == []
        assert SENTINEL not in r.text


async def test_audit_never_contains_values(admin_stack) -> None:
    async with admin_stack() as (client, maker, h):
        csrf = await h["login"](client)
        hdr = {"x-csrf-token": csrf}
        await client.post("/api/admin/items", headers=hdr,
                          json={"name": "av", "notes": SENTINEL + "-notes", "fields": [
                              {"name": "K", "secret": True, "value": SENTINEL},
                              {"name": "P", "secret": False, "value": SENTINEL + "-p"}]})
        su = await h["step_up"](client, csrf)
        await client.get("/api/admin/items/av/reveal", headers={"x-step-up-token": su})
        r = await client.get("/api/admin/audit?limit=100")
        assert r.status_code == 200
        assert SENTINEL not in r.text  # no value, notes text, or search term
