#!/usr/bin/env python3
"""
Canton low-level lab — touching the ledger by hand.

A small CLI that walks the hackathon flow using ONLY the validator
Admin API and the JSON Ledger API (no wallet SDK, no setup-proposal):

  1. token        -> get a JWT from Keycloak (test auth)
  2. discover      -> synchronizer id, DSO party, validator party, your user id
  3. create-party  -> allocate an EXTERNAL party (you hold the ed25519 key)
                      via /v0/admin/external-party/topology/{generate,submit}
  4. preapproval   -> create a TransferPreapprovalProposal (signed by you,
                      auto-accepted by the validator) so you can RECEIVE Canton Coin
  5. balance       -> read the ACS, filtered over the Holding interface
  6. transfer      -> (*) token-standard transfer to another party

State (your keys + party id) is saved to ./party.json — KEEP IT SECRET.
This is a DevNet key for a hackathon; never reuse it anywhere real.
"""

import base64
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

# --------------------------------------------------------------------------- #
# Config — override anything via environment variables.
# --------------------------------------------------------------------------- #
IDP_BASE       = os.environ.get("IDP_BASE", "https://auth.dev.digik.cantor8.tech")
IDP_REALM      = os.environ.get("IDP_REALM", "master")          # brief shows /realms/master
CLIENT_ID      = os.environ.get("CLIENT_ID", "hackathon")
CLIENT_SECRET  = os.environ.get("CLIENT_SECRET", "0JElLeAZK7fcRF4ngghM2s7XWxPgDYSD")

VALIDATOR_BASE = os.environ.get("VALIDATOR_BASE", "https://api.validator.dev.digik.cantor8.tech/api/validator")
LEDGER_BASE    = os.environ.get("LEDGER_BASE",    "https://api.validator.dev.digik.cantor8.tech/api/ledger")

# Registry that serves the token-standard endpoints for Canton Coin (Amulet).
# Usually the DSO's Scan app; on a validator it is often reachable via the
# scan-proxy. CONFIRM the exact base URL with the hackathon team.
REGISTRY_BASE  = os.environ.get("REGISTRY_BASE", f"{VALIDATOR_BASE}/v0/scan-proxy")

# Canton Coin instrument id. admin = DSO party (discovered at runtime).
INSTRUMENT_ID  = os.environ.get("INSTRUMENT_ID", "Amulet")

# DAML identifiers (package-name "#" references resolve to the live package).
HOLDING_IFACE  = "#splice-api-token-holding-v1:Splice.Api.Token.HoldingV1:Holding"
PREAPPROVAL_PROPOSAL_TPL = "#splice-wallet:Splice.Wallet.TransferPreapproval:TransferPreapprovalProposal"
TRANSFER_FACTORY_IFACE   = "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory"

STATE_FILE = Path(os.environ.get("STATE_FILE", "party.json"))
HTTP = httpx.Client(timeout=60.0, follow_redirects=True)


# --------------------------------------------------------------------------- #
# Tiny helpers
# --------------------------------------------------------------------------- #
def die(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def pretty(obj):
    print(json.dumps(obj, indent=2, sort_keys=False))


def load_state():
    if not STATE_FILE.exists():
        die(f"{STATE_FILE} not found — run `create-party` first.")
    return json.loads(STATE_FILE.read_text())


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2))
    os.chmod(STATE_FILE, 0o600)
    print(f"  saved -> {STATE_FILE} (chmod 600)")


def now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def plus_minutes_iso(minutes):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
_token_cache = {"value": None, "exp": 0}


def get_token():
    """client_credentials grant against Keycloak; cached until ~expiry."""
    if _token_cache["value"] and time.time() < _token_cache["exp"] - 30:
        return _token_cache["value"]
    url = f"{IDP_BASE}/realms/{IDP_REALM}/protocol/openid-connect/token"
    r = HTTP.post(url, data={
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    })
    r.raise_for_status()
    body = r.json()
    _token_cache["value"] = body["access_token"]
    _token_cache["exp"] = time.time() + int(body.get("expires_in", 600))
    return body["access_token"]


def jwt_claim(token, claim):
    """Decode (without verifying) a claim from the JWT payload."""
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)        # pad base64url
    return json.loads(base64.urlsafe_b64decode(payload)).get(claim)


def auth_headers():
    return {"Authorization": f"Bearer {get_token()}", "Content-Type": "application/json"}


# --------------------------------------------------------------------------- #
# HTTP wrappers
# --------------------------------------------------------------------------- #
def api_post(base, path, body):
    r = HTTP.post(f"{base}{path}", headers=auth_headers(), json=body)
    if r.status_code >= 400:
        die(f"POST {path} -> {r.status_code}\n{r.text}")
    return r.json() if r.text else {}


def api_get(base, path):
    r = HTTP.get(f"{base}{path}", headers=auth_headers())
    if r.status_code >= 400:
        die(f"GET {path} -> {r.status_code}\n{r.text}")
    return r.json() if r.text else {}


# --------------------------------------------------------------------------- #
# Discovery (synchronizer id, DSO party, validator party, ledger user)
# --------------------------------------------------------------------------- #
def get_synchronizer_id():
    res = api_get(LEDGER_BASE, "/v2/state/connected-synchronizers")
    syncs = res.get("connectedSynchronizers") or res.get("connected_synchronizers") or []
    if not syncs:
        die(f"no connected synchronizers in: {json.dumps(res)}")
    return syncs[0]["synchronizerId"]


def get_ledger_end():
    res = api_get(LEDGER_BASE, "/v2/state/ledger-end")
    return res["offset"]


def query_holdings(party_id, limit=200):
    """Return this party's Holding contracts (one per UTXO) from the ACS.

    Each item: {contractId, amount(float), instrumentId{admin,id}, locked, raw}.
    Note: the node caps a single ACS read (default 200 elements). A fresh
    hackathon party is far below that; for huge sets use the websocket stream.
    """
    offset = get_ledger_end()
    body = {
        "filter": {"filtersByParty": {party_id: {"cumulative": [{
            "identifierFilter": {"InterfaceFilter": {"value": {
                "interfaceId": HOLDING_IFACE,
                "includeInterfaceView": True,
                "includeCreatedEventBlob": True,
            }}}
        }]}}},
        "verbose": False,
        "activeAtOffset": offset,
    }
    res = api_post(LEDGER_BASE, f"/v2/state/active-contracts?limit={limit}", body)
    out = []
    for entry in res:
        ce = entry["contractEntry"]["JsActiveContract"]["createdEvent"]
        for view in ce.get("interfaceViews", []):
            v = view.get("viewValue") or {}
            out.append({
                "contractId": ce["contractId"],
                "amount": float(v["amount"]) if v.get("amount") else 0.0,
                "instrumentId": v.get("instrumentId"),
                "locked": bool(v.get("lock")),
                "raw": v,
            })
    return out


def get_dso_party():
    # On a validator the scan-proxy exposes the DSO party id.
    for path in ("/v0/scan-proxy/dso-party-id", "/v0/dso-party-id"):
        try:
            res = api_get(VALIDATOR_BASE, path)
            return res.get("dso_party_id") or res.get("dsoPartyId")
        except SystemExit:
            continue
    die("could not fetch DSO party id — confirm the scan-proxy path with the team.")


def get_user_id():
    """The ledger user behind the JWT (used as userId in ledger calls)."""
    return os.environ.get("LEDGER_USER_ID") or jwt_claim(get_token(), "sub")


def get_validator_party():
    """Validator operator party = primaryParty of the ledger user (override-able)."""
    if os.environ.get("VALIDATOR_PARTY"):
        return os.environ["VALIDATOR_PARTY"]
    user_id = get_user_id()
    res = api_get(LEDGER_BASE, f"/v2/users/{user_id}")
    user = res.get("user", res)
    return user.get("primaryParty")


# --------------------------------------------------------------------------- #
# 1. create-party  — allocate an EXTERNAL party via the validator Admin API
# --------------------------------------------------------------------------- #
def cmd_create_party(args):
    hint = args[0] if args else f"hack-{uuid.uuid4().hex[:8]}"

    # (a) fresh ed25519 keypair — YOU hold the private key (non-custodial).
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_raw = priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())
    pub_hex = pub_raw.hex()

    print(f"# generating external party '{hint}' (ed25519, you keep the key)")

    # (b) ask the validator to build the topology transactions.
    gen = api_post(VALIDATOR_BASE, "/v0/admin/external-party/topology/generate", {
        "party_hint": hint,
        "public_key": pub_hex,            # hex-encoded raw ed25519 public key
    })
    party_id = gen["party_id"]
    txs = gen["topology_txs"]
    print(f"# party_id = {party_id}")
    print(f"# {len(txs)} topology transaction(s) to sign")

    # (c) sign each tx hash with your key. signed_hash = hex( ed25519_sign(hash) )
    signed = []
    for tx in txs:
        sig = priv.sign(bytes.fromhex(tx["hash"]))     # ed25519 over raw hash bytes
        signed.append({"topology_tx": tx["topology_tx"], "signed_hash": sig.hex()})

    # (d) submit the signed topology -> party becomes live on the ledger.
    sub = api_post(VALIDATOR_BASE, "/v0/admin/external-party/topology/submit", {
        "public_key": pub_hex,
        "signed_topology_txs": signed,
    })
    party_id = sub.get("party_id", party_id)

    state = {
        "party_hint": hint,
        "party_id": party_id,
        "fingerprint": party_id.split("::")[1],
        "public_key_hex": pub_hex,
        "private_key_hex": priv_raw.hex(),     # DevNet-only secret!
    }
    save_state(state)
    print(f"\n✅ external party allocated:\n   {party_id}\n")
    print("Next: `preapproval`, then give this party_id to the team for some CC.")


# --------------------------------------------------------------------------- #
# External signing: prepare -> sign -> execute (needed for any tx by your party)
# --------------------------------------------------------------------------- #
def submit_as_external(commands, disclosed_contracts=None):
    state = load_state()
    party_id = state["party_id"]
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(state["private_key_hex"]))

    sync_id = get_synchronizer_id()
    user_id = get_user_id()

    prep = api_post(LEDGER_BASE, "/v2/interactive-submission/prepare", {
        "userId": user_id,
        "commandId": f"prep-{uuid.uuid4()}",
        "actAs": [party_id],
        "readAs": [],
        "synchronizerId": sync_id,
        "verboseHashing": False,
        "packageIdSelectionPreference": [],
        "commands": commands,
        "disclosedContracts": disclosed_contracts or [],
    })
    prepared = prep["preparedTransaction"]
    tx_hash_b64 = prep["preparedTransactionHash"]

    # Sign the prepared-transaction hash with your ed25519 key.
    signature = priv.sign(base64.b64decode(tx_hash_b64))
    sig_b64 = base64.b64encode(signature).decode()

    return api_post(LEDGER_BASE, "/v2/interactive-submission/execute", {
        "preparedTransaction": prepared,
        "hashingSchemeVersion": "HASHING_SCHEME_VERSION_V2",
        "userId": user_id,
        "submissionId": str(uuid.uuid4()),
        "deduplicationPeriod": {"Empty": {}},
        "partySignatures": {
            "signatures": [{
                "party": party_id,
                "signatures": [{
                    "format": "SIGNATURE_FORMAT_CONCAT",
                    "signature": sig_b64,
                    "signingAlgorithmSpec": "SIGNING_ALGORITHM_SPEC_ED25519",
                    "signedBy": state["fingerprint"],
                }],
            }],
        },
    })


# --------------------------------------------------------------------------- #
# 2. preapproval — create a TransferPreapprovalProposal (no setup-proposal!)
# --------------------------------------------------------------------------- #
def cmd_preapproval(args):
    state = load_state()
    party_id = state["party_id"]
    dso = get_dso_party()
    provider = get_validator_party()
    print(f"# receiver = {party_id}")
    print(f"# provider = {provider}  (validator operator, pays fees / renews)")
    print(f"# dso      = {dso}")

    cmd = {"CreateCommand": {
        "templateId": PREAPPROVAL_PROPOSAL_TPL,
        "createArguments": {
            "receiver": party_id,
            "provider": provider,
            "expectedDso": dso,
        },
    }}
    res = submit_as_external([cmd])
    print("\n✅ TransferPreapprovalProposal submitted. Validator automation will")
    print("   accept it and create the TransferPreapproval. Result:\n")
    pretty(res)
    print("\nFind the update/transaction id above and look it up in the explorer.")


# --------------------------------------------------------------------------- #
# 3. balance — read the ACS over the Holding interface
# --------------------------------------------------------------------------- #
def cmd_balance(args):
    state = load_state()
    party_id = state["party_id"]
    holdings = query_holdings(party_id)

    print(f"# {len(holdings)} Holding contract(s) for {party_id}\n")
    for h in holdings:
        inst = h["instrumentId"] or {}
        flag = " [LOCKED]" if h["locked"] else ""
        print(f"  {h['amount']:>20}  {inst.get('id')}  "
              f"(admin {inst.get('admin')}){flag}")
        print(f"      cid: {h['contractId']}")

    # balance is the sum of UNLOCKED Holding amounts, grouped by instrument.
    totals = {}
    for h in holdings:
        if h["locked"]:
            continue
        key = (h["instrumentId"] or {}).get("id", "?")
        totals[key] = totals.get(key, 0.0) + h["amount"]
    print("\n💰 unlocked balance (sum of Holding amounts):")
    for inst_id, amt in totals.items() or [("(none)", 0.0)]:
        print(f"   {amt} {inst_id}")


# --------------------------------------------------------------------------- #
# 4. transfer — (*) token-standard transfer to another party
# --------------------------------------------------------------------------- #
def cmd_transfer(args):
    if len(args) < 2:
        die("usage: transfer <receiver_party_id> <amount>")
    receiver, amount = args[0], args[1]
    state = load_state()
    sender = state["party_id"]

    # Spend unlocked holdings; derive the instrument from what we actually hold
    # (this DevNet uses C8POCoin admin=<validator party>, NOT Amulet/DSO).
    holdings = [h for h in query_holdings(sender) if not h["locked"]]
    if not holdings:
        die("no unlocked holdings to spend — ask the team for some CC first.")
    instrument = holdings[0]["instrumentId"]
    admin = instrument["admin"]
    spendable = [h for h in holdings if h["instrumentId"] == instrument]
    input_cids = [h["contractId"] for h in spendable]
    print(f"# instrument = {instrument}")
    print(f"# spending {len(input_cids)} holding(s), admin/registry = {admin}")

    transfer = {
        "sender": sender,
        "receiver": receiver,
        "amount": str(amount),
        "instrumentId": instrument,
        "requestedAt": now_iso(),
        "executeBefore": plus_minutes_iso(10),
        "inputHoldingCids": input_cids,
        "meta": {"values": {}},
    }

    # (a) ask the registry for the transfer factory + choice context.
    #     The registry is the instrument admin's app — REGISTRY_BASE must point
    #     at it (confirm the URL for this instrument with the team).
    factory = api_post(REGISTRY_BASE, "/registry/transfer-instruction/v1/transfer-factory", {
        "choiceArguments": {
            "expectedAdmin": admin,
            "transfer": transfer,
            "extraArgs": {"context": {"values": {}}, "meta": {"values": {}}},
        },
        "excludeDebugFields": False,
    })
    factory_id = factory["factoryId"]
    ctx = factory["choiceContext"]
    disclosed = ctx.get("disclosedContracts", [])
    print(f"# factory = {factory_id}  kind={factory.get('transferKind')}  "
          f"disclosed={len(disclosed)}")

    # (b) exercise TransferFactory_Transfer, feeding the registry's choice context.
    cmd = {"ExerciseCommand": {
        "templateId": TRANSFER_FACTORY_IFACE,
        "contractId": factory_id,
        "choice": "TransferFactory_Transfer",
        "choiceArgument": {
            "expectedAdmin": admin,
            "transfer": transfer,
            "extraArgs": {
                "context": ctx.get("choiceContextData", {"values": {}}),
                "meta": {"values": {}},
            },
        },
    }}
    res = submit_as_external([cmd], disclosed_contracts=disclosed)
    print("\n✅ transfer submitted:\n")
    pretty(res)


# --------------------------------------------------------------------------- #
# Utility commands
# --------------------------------------------------------------------------- #
def cmd_token(args):
    tok = get_token()
    print(tok)
    print(f"\n# sub (ledger user) = {jwt_claim(tok, 'sub')}", file=sys.stderr)


def cmd_discover(args):
    out = {
        "ledger_user_id": get_user_id(),
        "synchronizer_id": get_synchronizer_id(),
        "ledger_end_offset": get_ledger_end(),
        "dso_party": get_dso_party(),
        "validator_party": get_validator_party(),
    }
    pretty(out)


COMMANDS = {
    "token": cmd_token,
    "discover": cmd_discover,
    "create-party": cmd_create_party,
    "preapproval": cmd_preapproval,
    "balance": cmd_balance,
    "transfer": cmd_transfer,
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        print("commands:", ", ".join(COMMANDS))
        sys.exit(0)
    COMMANDS[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
