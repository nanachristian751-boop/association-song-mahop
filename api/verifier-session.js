const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).json({ error: "Méthode non autorisée" });
  }

 if (!SUPABASE_URL || !SERVICE_KEY || !ACCESS_SECRET) { 
    return res.status(500).json({ error: "Configuration serveur incomplète" });
  }

  try {
    const cookies = req.headers.cookie || "";
    const session = cookies
      .split(";")
      .map(item => item.trim())
      .find(item => item.startsWith("acjss_session="));

    if (!session) {
      return res.status(401).json({ success: false });
    }

    const token = session.substring("acjss_session=".length);
    const parts = token.split(".");

    if (parts.length !== 2) {
      return res.status(401).json({ success: false });
    }

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", ACCESS_SECRET)
      .update(payload)
      .digest("base64url");

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ success: false });
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!data.exp || data.exp <= Date.now()) {
      return res.status(401).json({ success: false });
    }

const response = await fetch(
  `${SUPABASE_URL}/rest/v1/acjss_codes_acces?id=eq.${encodeURIComponent(data.access_code_id)}&select=id,accès_rôle,actif`,
  {
    headers: {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`
    }
  }
);

if (!response.ok) {
  return res.status(401).json({ success: false });
}

const accounts = await response.json();
const account = accounts[0];

if (
  !account ||
  !account.actif ||
  account["accès_rôle"] !== data.role
) {
  return res.status(401).json({ success: false });
}

   return res.status(200).json({
  success: true,
  role: data.role,
  access_code_id: data.access_code_id
}); 

  } catch (error) {
    return res.status(401).json({ success: false });
  }
};
