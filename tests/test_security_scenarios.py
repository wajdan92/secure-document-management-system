"""Part 3 - Security testing and adversarial demonstration.

Every test is one controlled attack against our OWN application using test
accounts and test documents. Run with:   pytest -v -s tests/
The printed lines are the evidence included in the report."""
import io
import json
import sqlite3
import uuid

from app import crypto

SECRET = b"CONFIDENTIAL: Q4 salary sheet - alice only. Account no 0000-TEST-0000."


def banner(title):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def db(app):
    conn = sqlite3.connect(app.config["DB_PATH"])
    conn.row_factory = sqlite3.Row
    return conn


def check_failed(html, label):
    """True if the integrity page lists `label` as a failed check."""
    for item in html.decode().split('<li class="')[1:]:
        if label in item.split("</li>")[0]:
            return item.startswith("fail")
    return False


def audit_actions(app, action):
    return db(app).execute("SELECT * FROM audit_log WHERE action=? ORDER BY seq", (action,)).fetchall()


# ---------------------------------------------------------------- scenario 1
def test_1_unauthorized_document_access(app, login):
    banner("SCENARIO 1: Unauthorized document access")
    alice = login("alice")
    doc_id = alice.upload("salaries.txt", SECRET)
    print(f"alice uploaded salaries.txt -> {doc_id}")

    charlie = login("charlie")
    for path in (f"/documents/{doc_id}", f"/documents/{doc_id}/download",
                 f"/documents/{doc_id}/verify"):
        r = charlie.get(path)
        print(f"charlie GET {path:60} -> HTTP {r.status_code}")
        assert r.status_code == 404
        assert SECRET not in r.data

    # Admin has no implicit right to read users' documents (least privilege).
    admin = login("admin")
    r = admin.get(f"/documents/{doc_id}/download")
    print(f"admin   GET /documents/<id>/download -> HTTP {r.status_code} (admin cannot read)")
    assert r.status_code == 404

    denied = audit_actions(app, "ACCESS_DENIED")
    print(f"audit: {len(denied)} ACCESS_DENIED records, e.g. "
          f"{denied[0]['actor_name']} {denied[0]['target']} {denied[0]['details']}")
    assert len(denied) == 4


# ---------------------------------------------------------------- scenario 2
def test_2_identifier_manipulation(app, login):
    banner("SCENARIO 2: Identifier manipulation (IDOR)")
    alice = login("alice")
    alice_doc = alice.upload("alice-plan.txt", SECRET)
    bob = login("bob")
    bob_doc = bob.upload("bob-notes.txt", b"bob's own notes")
    print(f"bob legitimately opens his doc  {bob_doc}: HTTP {bob.get(f'/documents/{bob_doc}').status_code}")

    # Bob edits the ID in the URL / form to alice's document id.
    tampered = [("GET", f"/documents/{alice_doc}/download", None),
                ("POST", f"/documents/{alice_doc}/delete", {}),
                ("POST", f"/documents/{alice_doc}/share", {"username": "bob", "role": "editor"}),
                ("POST", f"/documents/{alice_doc}/update",
                 {"file": (io.BytesIO(b"overwritten"), "x.txt")})]
    for method, path, data in tampered:
        r = bob.get(path) if method == "GET" else bob.post(path, data,
                                                           content_type="multipart/form-data")
        print(f"bob {method:4} {path:62} -> HTTP {r.status_code}")
        assert r.status_code == 404

    # An existing-but-forbidden id and a random id give the SAME response,
    # so ids cannot be enumerated.
    r_exists = bob.get(f"/documents/{alice_doc}")
    r_random = bob.get(f"/documents/{uuid.uuid4()}")
    print(f"existing-but-forbidden id: {r_exists.status_code}; random id: {r_random.status_code}; "
          f"bodies identical: {r_exists.data == r_random.data}")
    assert r_exists.status_code == r_random.status_code == 404
    assert r_exists.data == r_random.data

    # Alice's document is untouched and still hers alone.
    assert db(app).execute("SELECT COUNT(*) FROM permissions WHERE doc_id=?",
                           (alice_doc,)).fetchone()[0] == 1
    r = alice.get(f"/documents/{alice_doc}/download")
    assert r.status_code == 200 and r.data == SECRET
    print("alice's document unchanged; only alice holds a permission on it")


# ---------------------------------------------------------------- scenario 3
def test_3_storage_exposure(app, login):
    banner("SCENARIO 3: Storage + database exposure (attacker copies the files)")
    alice = login("alice")
    doc_id = alice.upload("merger-plan-2026.txt", SECRET)
    alice.post(f"/documents/{doc_id}/share", {"username": "bob", "role": "viewer"})

    blobs = list(app.config["STORAGE_DIR"].glob("*.bin"))
    db_bytes = app.config["DB_PATH"].read_bytes()
    print(f"attacker obtains storage dir ({len(blobs)} blob) and the database file "
          f"({len(db_bytes)} bytes), but NOT the key directory or any password")

    for b in blobs:
        data = b.read_bytes()
        print(f"blob {b.name}: first 32 bytes = {data[:32].hex()}")
        assert SECRET not in data and b"CONFIDENTIAL" not in data
    assert b"merger-plan" not in db_bytes, "filename must not be stored in clear"
    assert SECRET not in db_bytes
    print("CANNOT learn: document contents, filenames (encrypted), passwords (Argon2id),")
    print("              private keys (AES-GCM under password-derived key), DEKs (RSA-OAEP wrapped)")

    conn = db(app)
    row = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    user = conn.execute("SELECT * FROM users WHERE username='alice'").fetchone()
    print(f"password_hash: {user['password_hash'][:40]}...")
    # Offline attempt: try to unlock alice's private key with a guessed password.
    try:
        crypto.decrypt_private_key(user["enc_private_key"], user["kek_salt"], user["pk_nonce"],
                                   "password123")
        unlocked = True
    except crypto.IntegrityError:
        unlocked = False
    print(f"guess 'password123' to unlock alice's private key -> success={unlocked}")
    assert not unlocked
    # Try a random key against the blob.
    try:
        crypto.decrypt_blob(crypto.new_dek(), blobs[0].read_bytes(),
                            crypto.doc_aad(doc_id, row["version"]))
        broke = True
    except crypto.IntegrityError:
        broke = False
    assert not broke
    perms = conn.execute("SELECT user_id, role FROM permissions WHERE doc_id=?", (doc_id,)).fetchall()
    print(f"CAN learn (metadata): usernames, doc id, owner_id={row['owner_id']}, size={row['size']} "
          f"bytes, timestamps, version, who-shares-with-whom={[tuple(p) for p in perms]}")


# ---------------------------------------------------------------- scenario 4
def test_4_document_modification(app, login):
    banner("SCENARIO 4: Stored document modified outside the application")
    alice = login("alice")
    doc_id = alice.upload("contract.txt", SECRET)
    row = db(app).execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    blob_path = app.config["STORAGE_DIR"] / f"{row['storage_name']}.bin"

    # 4a: flip one byte of the encrypted file on disk.
    data = bytearray(blob_path.read_bytes())
    data[40] ^= 0x01
    blob_path.write_bytes(bytes(data))
    print("attacker flipped 1 bit in the stored blob")
    r = alice.get(f"/documents/{doc_id}/download")
    print(f"alice download -> HTTP {r.status_code} (download blocked)")
    assert r.status_code == 409 and b"Tampering detected" in r.data
    r = alice.get(f"/documents/{doc_id}/verify")
    for label in ("SHA-512 of stored blob matches recorded hash",
                  "AES-256-GCM authentication tag verifies"):
        assert check_failed(r.data, label)
        print(f"  ✖ {label}")

    # 4b: smarter attacker also updates the SHA-512 in the database.
    conn = db(app)
    conn.execute("UPDATE documents SET blob_sha512=? WHERE id=?",
                 (crypto.sha512_hex(bytes(data)), doc_id))
    conn.commit()
    print("attacker also rewrote blob_sha512 in the DB to match the modified blob")
    r = alice.get(f"/documents/{doc_id}/verify")
    assert check_failed(r.data, "RSA-PSS signature of last writer is valid")
    print("  ✖ RSA-PSS signature of last writer is valid  (attacker has no private key to re-sign)")

    # Admin integrity scan (no decryption key needed) flags it too.
    admin = login("admin")
    r = admin.get("/admin/integrity")
    assert b"Tampered" in r.data
    print("admin integrity scan -> TAMPERED")
    fails = audit_actions(app, "INTEGRITY_FAILURE")
    print(f"audit: {len(fails)} INTEGRITY_FAILURE record(s)")
    assert fails


# ---------------------------------------------------------------- scenario 5
def test_5_privilege_misuse(app, login):
    banner("SCENARIO 5: Privilege misuse (operation beyond assigned permission)")
    alice = login("alice")
    doc_id = alice.upload("policy.txt", SECRET)
    alice.post(f"/documents/{doc_id}/share", {"username": "bob", "role": "viewer"})
    bob = login("bob")
    assert bob.get(f"/documents/{doc_id}/download").status_code == 200
    print("bob (viewer) can download: HTTP 200")
    page = bob.get(f"/documents/{doc_id}").data
    for action in ("update", "share", "revoke", "delete"):
        assert f"/documents/{doc_id}/{action}".encode() not in page
    print("bob's page shows no update/share/revoke/delete forms (UI matches the policy)")

    attempts = [("update", {"file": (io.BytesIO(b"evil"), "p.txt")}),
                ("share", {"username": "charlie", "role": "editor"}),
                ("revoke", {"user_id": "1"}),
                ("delete", {})]
    for action, data in attempts:
        r = bob.post(f"/documents/{doc_id}/{action}", data, content_type="multipart/form-data")
        print(f"bob (viewer) POST {action:7} -> HTTP {r.status_code}")
        assert r.status_code == 403

    # Editor may upload a new version but still may not share or delete.
    alice.post(f"/documents/{doc_id}/share", {"username": "charlie", "role": "editor"})
    charlie = login("charlie")
    r = charlie.post(f"/documents/{doc_id}/update", {"file": (io.BytesIO(b"v2 text"), "p.txt")},
                     content_type="multipart/form-data")
    print(f"charlie (editor) update -> HTTP {r.status_code} (allowed)")
    assert r.status_code == 302
    for action in ("share", "delete"):
        r = charlie.post(f"/documents/{doc_id}/{action}", {"username": "bob", "role": "editor"})
        print(f"charlie (editor) {action:7} -> HTTP {r.status_code}")
        assert r.status_code == 403

    # Normal user tries admin pages; registration cannot smuggle a role.
    for path in ("/admin/users", "/admin/audit", "/admin/integrity"):
        r = bob.get(path)
        print(f"bob GET {path:18} -> HTTP {r.status_code}")
        assert r.status_code == 403
    anon = type(bob)(app)
    anon.post("/register", {"username": "mallory", "password": "MalloryPass1",
                            "confirm": "MalloryPass1", "role": "admin"})
    role = db(app).execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0]
    print(f"register with role=admin in form -> created role '{role}'")
    assert role == "user"
    # Missing CSRF token is rejected.
    r = bob.c.post(f"/documents/{doc_id}/delete", data={})
    print(f"POST without CSRF token -> HTTP {r.status_code}")
    assert r.status_code == 400
    print(f"audit: {len(audit_actions(app, 'PRIVILEGE_DENIED'))} PRIVILEGE_DENIED records")


# ---------------------------------------------------------------- scenario 6
def test_6_permission_revocation(app, login):
    banner("SCENARIO 6: Access after permission revocation")
    alice = login("alice")
    doc_id = alice.upload("roadmap.txt", SECRET)
    alice.post(f"/documents/{doc_id}/share", {"username": "bob", "role": "viewer"})
    bob = login("bob")
    r = bob.get(f"/documents/{doc_id}/download")
    assert r.status_code == 200
    print("bob downloads while authorised: HTTP 200 (bob now has a local copy)")

    # Simulate a malicious bob who also captured his unwrapped DEK while authorised.
    conn = db(app)
    u = conn.execute("SELECT * FROM users WHERE username='bob'").fetchone()
    bob_priv = crypto.decrypt_private_key(u["enc_private_key"], u["kek_salt"], u["pk_nonce"],
                                          "BobPass12345")
    wrapped = conn.execute("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=?",
                           (doc_id, u["id"])).fetchone()[0]
    stolen_dek = crypto.unwrap_dek(bob_priv, wrapped)

    r = alice.post(f"/documents/{doc_id}/revoke", {"user_id": str(u["id"])})
    assert r.status_code == 302
    print("alice revokes bob")

    for path in (f"/documents/{doc_id}", f"/documents/{doc_id}/download"):
        r = bob.get(path)
        print(f"bob GET {path:60} -> HTTP {r.status_code}")
        assert r.status_code == 404
    left = conn.execute("SELECT COUNT(*) FROM document_keys WHERE doc_id=? AND user_id=?",
                        (doc_id, u["id"])).fetchone()[0]
    print(f"bob's wrapped key rows remaining: {left}")
    assert left == 0

    row = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    blob = (app.config["STORAGE_DIR"] / f"{row['storage_name']}.bin").read_bytes()
    try:
        crypto.decrypt_blob(stolen_dek, blob, crypto.doc_aad(doc_id, row["version"]))
        still_works = True
    except crypto.IntegrityError:
        still_works = False
    print(f"bob's previously captured DEK decrypts the stored document after revocation: {still_works}"
          f"  (key rotated, now v{row['version']})")
    assert not still_works
    assert alice.get(f"/documents/{doc_id}/download").data == SECRET
    print("LIMITATION: the copy bob downloaded before revocation cannot be recalled.")

    # Time-limited share expires automatically.
    alice.post(f"/documents/{doc_id}/share", {"username": "charlie", "role": "viewer",
                                              "expires_days": "-0.001"})
    charlie = login("charlie")
    r = charlie.get(f"/documents/{doc_id}/download")
    print(f"charlie with an expired share -> HTTP {r.status_code}")
    assert r.status_code == 404


# ---------------------------------------------------------------- scenario 7
def test_7_audit_tampering(app, login):
    banner("SCENARIO 7: Audit record tampering")
    alice = login("alice")
    doc_id = alice.upload("evidence.txt", SECRET)
    login("charlie").get(f"/documents/{doc_id}/download")       # creates an ACCESS_DENIED record
    admin = login("admin")
    assert b"Audit log is intact" in admin.get("/admin/audit/verify").data
    print("baseline: audit chain verifies")

    conn = db(app)
    # 7a: an UPDATE / DELETE through SQL is refused by the append-only triggers.
    for sql in ("UPDATE audit_log SET actor_name='bob' WHERE action='ACCESS_DENIED'",
                "DELETE FROM audit_log WHERE action='ACCESS_DENIED'"):
        try:
            conn.execute(sql)
            blocked = False
        except sqlite3.IntegrityError as e:
            blocked = str(e)
        print(f"{sql[:45]:45}... -> blocked: {blocked}")
        assert blocked

    # 7b: attacker with file access drops the triggers and rewrites a record,
    #     even recomputing a plain SHA-512 (they do not have the HMAC key).
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("DROP TRIGGER audit_no_delete")
    target = conn.execute("SELECT * FROM audit_log WHERE action='ACCESS_DENIED'").fetchone()
    fake_hash = crypto.sha512_hex(b"forged")
    conn.execute("UPDATE audit_log SET actor_name='bob', entry_hash=? WHERE seq=?",
                 (fake_hash, target["seq"]))
    conn.commit()
    print(f"attacker dropped triggers and changed entry #{target['seq']} actor charlie -> bob")
    r = admin.get("/admin/audit/verify")
    assert b"tampering detected" in r.data and b"HMAC mismatch" in r.data
    print(f"verify -> TAMPERING DETECTED: entry #{target['seq']} contents modified (HMAC mismatch)")

    # 7c: deleting a record in the middle leaves a gap / broken link.
    conn.execute("UPDATE audit_log SET actor_name='charlie', entry_hash=? WHERE seq=?",
                 (target["entry_hash"], target["seq"]))
    conn.execute("DELETE FROM audit_log WHERE seq=?", (target["seq"],))
    conn.commit()
    r = admin.get("/admin/audit/verify")
    assert b"Gap in sequence" in r.data
    print(f"deleted entry #{target['seq']} -> verify reports 'Gap in sequence ... records deleted'")

    # 7d: truncating the newest records is caught by the external checkpoint.
    with app.app_context():
        from app.audit import verify_chain
        conn.execute("DELETE FROM audit_log WHERE seq >= ?", (target["seq"] - 1,))
        conn.commit()
        ok, problems, _ = verify_chain()
    print("deleted the most recent records -> " + "; ".join(p for p in problems if "Checkpoint" in p))
    assert any("Checkpoint" in p for p in problems)


# ------------------------------------------------------- functional coverage
def test_functional_happy_path(app, login):
    banner("FUNCTIONAL: register, login, upload, share, edit, verify, delete")
    anon = login("alice").__class__(app)
    r = anon.post("/register", {"username": "dave", "password": "DavePass1234",
                                "confirm": "DavePass1234"})
    assert r.status_code == 302
    weak = anon.post("/register", {"username": "eve", "password": "short", "confirm": "short"})
    assert b"at least 10" in weak.data
    alice = login("alice")
    doc_id = alice.upload("report.pdf", b"%PDF-1.4 test")
    assert b"report.pdf" in alice.get("/").data
    alice.post(f"/documents/{doc_id}/share", {"username": "bob", "role": "editor"})
    bob = login("bob")
    assert b"report.pdf" in bob.get("/").data
    bob.post(f"/documents/{doc_id}/update", {"file": (io.BytesIO(b"v2"), "r.pdf")},
             content_type="multipart/form-data")
    assert alice.get(f"/documents/{doc_id}/download").data == b"v2"
    assert b"Document is intact" in alice.get(f"/documents/{doc_id}/verify").data
    alice.post(f"/documents/{doc_id}/delete")
    assert alice.get(f"/documents/{doc_id}").status_code == 404
    assert not list(app.config["STORAGE_DIR"].glob("*.bin"))
    assert db(app).execute("SELECT COUNT(*) FROM document_keys").fetchone()[0] == 0
    print("all functional steps passed; delete removed blob and all wrapped keys")


def test_login_lockout_and_no_secrets_in_logs(app, login):
    banner("AUTH: brute-force lockout and log hygiene")
    c = login("alice").__class__(app)
    codes = [c.post("/login", {"username": "bob", "password": f"wrong{i}"}).status_code
             for i in range(6)]
    print(f"6 wrong passwords for bob -> {codes}")
    assert codes[-1] == 429
    r = c.post("/login", {"username": "bob", "password": "BobPass12345"})
    print(f"correct password while locked -> HTTP {r.status_code}")
    assert r.status_code == 429
    dump = json.dumps([dict(r) for r in db(app).execute("SELECT * FROM audit_log")])
    for secret in ("BobPass12345", "wrong1", "AlicePass123"):
        assert secret not in dump
    print("no passwords appear anywhere in the audit log")
