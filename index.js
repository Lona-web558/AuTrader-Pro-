/**
 * ═══════════════════════════════════════════════════════════
 *  AuTrader Pro — PayFast Payouts Cloud Function
 *  Firebase Functions (Node.js 18)
 *  Auth: Merchant ID + Merchant Key only (no passphrase)
 *  No Firestore dependency — pure API relay
 * ═══════════════════════════════════════════════════════════
 */

const functions = require("firebase-functions");
const crypto    = require("crypto");
const https     = require("https");

/* ─── PAYFAST CREDENTIALS ─────────────────────────────────
   Set once via Firebase CLI:
     firebase functions:config:set \
       payfast.merchant_id="13828243" \
       payfast.merchant_key="bujciooz9vr6i"
──────────────────────────────────────────────────────────── */
function getCreds() {
  const cfg = functions.config();
  return {
    merchantId:  cfg.payfast?.merchant_id  || "13828243",
    merchantKey: cfg.payfast?.merchant_key || "bujciooz9vr6i",
  };
}

const PF_API = {
  sandbox: "https://api.payfast.co.za/adhoc?testing=true",
  live:    "https://api.payfast.co.za/adhoc",
};

/* ═══════════════════════════════════════════════════════════
   POST /payoutRequest
   Receives withdrawal from AuTrader front-end,
   signs it, forwards to PayFast Payouts API,
   returns result.
═══════════════════════════════════════════════════════════ */
exports.payoutRequest = functions
  .region("us-central1")
  .https.onRequest(async (req, res) => {

    /* ── CORS ── */
    res.set("Access-Control-Allow-Origin",  "*");
    res.set("Access-Control-Allow-Methods", "POST, OPTIONS");
    res.set("Access-Control-Allow-Headers", "Content-Type");
    if (req.method === "OPTIONS") return res.status(204).send("");
    if (req.method !== "POST")    return res.status(405).json({ error: "Method not allowed" });

    const {
      reference,
      amount,
      name,
      bank,
      accountNo,
      branchCode,
      accountType = "current",
      email,
      environment = "sandbox",
    } = req.body;

    /* ── Validate required fields ── */
    const missing = [];
    if (!reference)  missing.push("reference");
    if (!amount)     missing.push("amount");
    if (!name)       missing.push("name");
    if (!bank)       missing.push("bank");
    if (!accountNo)  missing.push("accountNo");
    if (!branchCode) missing.push("branchCode");
    if (!email)      missing.push("email");

    if (missing.length) {
      return res.status(400).json({ error: "Missing fields: " + missing.join(", ") });
    }

    const amountNum = parseFloat(amount);
    if (isNaN(amountNum) || amountNum < 10) {
      return res.status(400).json({ error: "Minimum payout is R10.00" });
    }

    const creds     = getCreds();
    const timestamp = new Date().toISOString().replace("T", " ").substring(0, 19);

    /* ── Map bank name to universal branch code ── */
    const bankBranchMap = {
      ABSA:      "632005",
      CAPITEC:   "470010",
      FNB:       "250655",
      NEDBANK:   "198765",
      STANDARD:  "051001",
      AFRICAN:   "430000",
      BIDVEST:   "462005",
      DISCOVERY: "679000",
      TYME:      "678910",
    };

    const accountTypeMap = {
      current:      "1",
      savings:      "2",
      transmission: "3",
    };

    const resolvedBranch = bankBranchMap[bank] || branchCode;

    /* ── Build PayFast payload ── */
    const payload = {
      merchant_id:  creds.merchantId,
      merchant_key: creds.merchantKey,
      m_payment_id: reference,
      amount:       Math.round(amountNum * 100).toString(), // PayFast expects cents
      name,
      email,
      bank:         resolvedBranch,
      bank_account: accountNo,
      account_type: accountTypeMap[accountType] || "1",
      description:  "AuTrader Pro withdrawal " + reference,
      notify_url:   "https://us-central1-autrader-pro.cloudfunctions.net/payoutNotify",
    };

    /* ── Generate signature ── */
    payload.signature = buildSignature(payload, creds.merchantKey);

    /* ── Call PayFast Payouts API ── */
    const apiUrl = environment === "live" ? PF_API.live : PF_API.sandbox;

    let pfResult;
    try {
      pfResult = await postToPayFast(apiUrl, payload, {
        "merchant-id": creds.merchantId,
        "timestamp":   timestamp,
        "version":     "v1",
      });
    } catch (err) {
      console.error("PayFast API call failed:", err.message);
      return res.status(502).json({ error: "Could not reach PayFast: " + err.message });
    }

    console.log("PayFast payout response:", pfResult.statusCode, pfResult.body);

    /* ── Return result to AuTrader front-end ── */
    if (pfResult.statusCode === 200) {
      let pfRef = null;
      try {
        const parsed = JSON.parse(pfResult.body);
        pfRef = parsed?.data?.payout_id || parsed?.payout_id || null;
      } catch (_) {}

      return res.status(200).json({
        success:     true,
        reference,
        payfast_ref: pfRef,
        message:     "Payout accepted by PayFast. EFT arriving 1-2 business days.",
      });

    } else {
      let errMsg = "PayFast rejected the payout request.";
      try {
        const parsed = JSON.parse(pfResult.body);
        errMsg = parsed?.data?.message || parsed?.message || errMsg;
      } catch (_) {}

      return res.status(200).json({
        success: false,
        error:   errMsg,
        pf_code: pfResult.statusCode,
      });
    }
  });

/* ═══════════════════════════════════════════════════════════
   POST /payoutNotify
   PayFast calls this when EFT status updates.
   Logs to Firebase Functions console.
═══════════════════════════════════════════════════════════ */
exports.payoutNotify = functions
  .region("us-central1")
  .https.onRequest(async (req, res) => {
    console.log("PayFast payout notify:", JSON.stringify(req.body));
    return res.status(200).send("OK");
  });

/* ═══════════════════════════════════════════════════════════
   HELPER: PayFast signature
   Sorted alphabetical query string → MD5
   Merchant key used as the secret (no passphrase needed)
═══════════════════════════════════════════════════════════ */
function buildSignature(data, merchantKey) {
  // Sort keys alphabetically, build query string
  const queryString = Object.keys(data)
    .filter(k => data[k] !== "" && data[k] != null)
    .sort()
    .map(k => `${k}=${encodeURIComponent(String(data[k])).replace(/%20/g, "+")}`)
    .join("&");

  // Append merchant key as signing secret
  const toHash = queryString + `&merchant_key=${encodeURIComponent(merchantKey).replace(/%20/g, "+")}`;

  return crypto.createHash("md5").update(toHash).digest("hex");
}

/* ═══════════════════════════════════════════════════════════
   HELPER: HTTPS POST
═══════════════════════════════════════════════════════════ */
function postToPayFast(url, payload, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const body   = JSON.stringify(payload);
    const urlObj = new URL(url);

    const options = {
      hostname: urlObj.hostname,
      path:     urlObj.pathname + urlObj.search,
      method:   "POST",
      headers:  {
        "Content-Type":   "application/json",
        "Content-Length": Buffer.byteLength(body),
        ...extraHeaders,
      },
    };

    const req = https.request(options, (pfRes) => {
      let data = "";
      pfRes.on("data", chunk => data += chunk);
      pfRes.on("end", () => resolve({ statusCode: pfRes.statusCode, body: data }));
    });

    req.on("error", reject);
    req.setTimeout(15000, () => {
      req.destroy();
      reject(new Error("PayFast API timed out after 15s"));
    });

    req.write(body);
    req.end();
  });
}
