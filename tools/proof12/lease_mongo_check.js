/**
 * W3-PF33 — prove notify-dispatch lease acquire/fence against real mongod.
 *
 * Mirrors sidecar/app/notifications/dispatch.py try_hold_dispatch_lease +
 * _fence_dispatch_lease ($$NOW path): {_id}-only upsert filter + $cond pipeline
 * (no $expr in upsert); fence keeps $expr with upsert=false.
 *
 * Typed expires_at (pf33-r2): grant when missing/null OR (date AND <= now);
 * refuse string/number/other types for a foreign holder.
 *
 * Usage (CTO host, pinned mongo:8):
 *   mongosh 'mongodb://127.0.0.1:27017/pf33_lease_check' tools/proof12/lease_mongo_check.js
 *
 * Prints one PASS/FAIL line per case; exits 0 only if all pass.
 */

const LEASE_COLL = "notification_dispatch_lease";
const LEASE_ID = "notify_dispatch";
const TTL_MS = 150 * 1000;
const DB_NAME = "pf33_lease_check";

const dbh = db.getSiblingDB(DB_NAME);
const coll = dbh.getCollection(LEASE_COLL);

function canTake(holder, nowExpr) {
  // Product _lease_can_take_expr: self OR missing/null OR (date AND <= now).
  const expiresTakeable = {
    $or: [
      {$eq: [{$type: "$expires_at"}, "missing"]},
      {$eq: [{$type: "$expires_at"}, "null"]},
      {
        $and: [
          {$eq: [{$type: "$expires_at"}, "date"]},
          {$lte: ["$expires_at", nowExpr]},
        ],
      },
    ],
  };
  return {
    $or: [
      {$eq: ["$holder", holder]},
      expiresTakeable,
    ],
  };
}

function acquirePipeline(holder, nowExpr, expiresExpr) {
  const can = canTake(holder, nowExpr);
  return [
    {
      $set: {
        holder: {$cond: [can, holder, "$holder"]},
        expires_at: {$cond: [can, expiresExpr, "$expires_at"]},
        renewed_at: {$cond: [can, nowExpr, "$renewed_at"]},
      },
    },
  ];
}

function tryHold(holder) {
  // Exact product shape ($$NOW path): filter {_id} only, upsert=true, pipeline $cond.
  const doc = coll.findOneAndUpdate(
    {_id: LEASE_ID},
    acquirePipeline(holder, "$$NOW", {$add: ["$$NOW", TTL_MS]}),
    {upsert: true, returnDocument: "after"},
  );
  return doc && doc.holder === holder;
}

function tryHoldWithNow(holder, nowDate) {
  // Product ``now=`` test hook: same {_id}+$cond shape with a frozen Date instead of $$NOW.
  const doc = coll.findOneAndUpdate(
    {_id: LEASE_ID},
    acquirePipeline(holder, nowDate, new Date(nowDate.getTime() + TTL_MS)),
    {upsert: true, returnDocument: "after"},
  );
  return doc && doc.holder === holder;
}

function fence(holder) {
  // Exact product fence: holder + $expr unexpired, upsert=false.
  const doc = coll.findOneAndUpdate(
    {
      _id: LEASE_ID,
      holder: holder,
      $expr: {$gt: ["$expires_at", "$$NOW"]},
    },
    [
      {
        $set: {
          holder: holder,
          expires_at: {$add: ["$$NOW", TTL_MS]},
          renewed_at: "$$NOW",
        },
      },
    ],
    {upsert: false, returnDocument: "after"},
  );
  return !!(doc && doc.holder === holder);
}

function assertExprUpsertStillForbidden() {
  // Control: the old acquire filter must still fail on this mongod.
  let raised = false;
  let code = null;
  try {
    coll.findOneAndUpdate(
      {
        _id: LEASE_ID + "_expr_probe",
        $or: [
          {holder: "probe"},
          {$expr: {$lte: ["$expires_at", "$$NOW"]}},
          {expires_at: {$exists: false}},
        ],
      },
      [
        {
          $set: {
            holder: "probe",
            expires_at: {$add: ["$$NOW", TTL_MS]},
            renewed_at: "$$NOW",
          },
        },
      ],
      {upsert: true, returnDocument: "after"},
    );
  } catch (e) {
    raised = true;
    code = e.code || (e.errorLabels && e.code) || (e.message && /224/.test(String(e)) ? 224 : null);
    if (e.code === undefined && e.message) {
      // mongosh may wrap; look for 224 in message / errorResponse.
      const er = e.errorResponse || e;
      code = er.code || code;
    }
  }
  coll.deleteOne({_id: LEASE_ID + "_expr_probe"});
  return raised && code === 224;
}

const results = [];

function check(name, ok) {
  results.push({name, ok: !!ok});
  print((ok ? "PASS" : "FAIL") + "  " + name);
}

// Fresh collection each run.
coll.drop();

check("control: $expr in upsert filter still raises 224", assertExprUpsertStillForbidden());

check("empty collection: first acquire grants", tryHold("holder-a") === true);
let doc = coll.findOne({_id: LEASE_ID});
check("empty collection: lease doc written", !!(doc && doc.holder === "holder-a" && doc.expires_at));

check("renew by holder", tryHold("holder-a") === true);
doc = coll.findOne({_id: LEASE_ID});
check("renew: holder unchanged", !!(doc && doc.holder === "holder-a"));

check("peer refused while unexpired", tryHold("holder-b") === false);
doc = coll.findOne({_id: LEASE_ID});
check("peer refused: holder still a", !!(doc && doc.holder === "holder-a"));

// Force an expired doc (wall clock in the past) then peer takeover.
const past = new Date(Date.now() - 60 * 1000);
coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: past, renewed_at: past}},
);
check("takeover after forced expiry", tryHold("holder-b") === true);
doc = coll.findOne({_id: LEASE_ID});
check("takeover: holder is b", !!(doc && doc.holder === "holder-b"));

// Fence on expired doc must refuse (does not reclaim).
coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-b", expires_at: past, renewed_at: past}},
);
check("fence on expired doc refused", fence("holder-b") === false);
doc = coll.findOne({_id: LEASE_ID});
check("fence refused: doc not renewed past now", !!(doc && doc.expires_at <= new Date()));

// --- pf33-r2: typed expires_at ($$NOW path) ---
coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: "not-a-date", renewed_at: new Date()}},
);
check("$$NOW: foreign string expires_at refused", tryHold("holder-b") === false);
doc = coll.findOne({_id: LEASE_ID});
check("$$NOW: string refused keeps holder a", !!(doc && doc.holder === "holder-a" && doc.expires_at === "not-a-date"));

coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: null, renewed_at: new Date()}},
);
check("$$NOW: foreign null expires_at granted", tryHold("holder-b") === true);
doc = coll.findOne({_id: LEASE_ID});
check("$$NOW: null granted holder is b", !!(doc && doc.holder === "holder-b"));

coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: NumberLong("1700000000000"), renewed_at: new Date()}},
);
check("$$NOW: foreign number expires_at refused", tryHold("holder-b") === false);
doc = coll.findOne({_id: LEASE_ID});
check("$$NOW: number refused keeps holder a", !!(doc && doc.holder === "holder-a"));

// --- pf33-r2: typed expires_at (now= / frozen Date path) ---
const frozen = new Date(Date.now() + 5 * 1000);
coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: "corrupt", renewed_at: frozen}},
);
check("now=: foreign string expires_at refused", tryHoldWithNow("holder-b", frozen) === false);
doc = coll.findOne({_id: LEASE_ID});
check("now=: string refused keeps holder a", !!(doc && doc.holder === "holder-a" && doc.expires_at === "corrupt"));

coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: null, renewed_at: frozen}},
);
check("now=: foreign null expires_at granted", tryHoldWithNow("holder-b", frozen) === true);
doc = coll.findOne({_id: LEASE_ID});
check("now=: null granted holder is b", !!(doc && doc.holder === "holder-b"));

coll.updateOne(
  {_id: LEASE_ID},
  {$set: {holder: "holder-a", expires_at: 42, renewed_at: frozen}},
);
check("now=: foreign number expires_at refused", tryHoldWithNow("holder-b", frozen) === false);
doc = coll.findOne({_id: LEASE_ID});
check("now=: number refused keeps holder a", !!(doc && doc.holder === "holder-a"));

const failed = results.filter((r) => !r.ok);
print("");
print("SUMMARY  " + (results.length - failed.length) + "/" + results.length + " passed");
if (failed.length) {
  quit(1);
}
quit(0);
