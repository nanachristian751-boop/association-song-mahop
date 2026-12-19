
const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).json({
      success: false,
      error: "Méthode non autorisée"
    });
  }

  if (!SUPABASE_URL || !SERVICE_KEY || !ACCESS_SECRET) {
    return res.status(500).json({
      success: false,
      error: "Configuration serveur incomplète"
    });
  }

  try {
    const cookies = req.headers.cookie || "";

    const session = cookies
      .split(";")
      .map(item => item.trim())
      .find(item => item.startsWith("acjss_session="));

    if (!session) {
      return res.status(401).json({
        success: false,
        error: "Connexion requise"
      });
    }

    const token = session.substring("acjss_session=".length);
    const parts = token.split(".");

    if (parts.length !== 2) {
      return res.status(401).json({
        success: false,
        error: "Session invalide"
      });
    }

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", ACCESS_SECRET)
      .update(payload)
      .digest("base64url");

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (
      a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)
    ) {
      return res.status(401).json({
        success: false,
        error: "Signature invalide"
      });
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (
      !data.exp ||
      data.exp <= Date.now() ||
      !data.access_code_id
    ) {
      return res.status(401).json({
        success: false,
        error: "Session expirée"
      });
    }

    const response = await fetch(
      `${SUPABASE_URL}/rest/v1/acjss_codes_acces?id=eq.${encodeURIComponent(data.access_code_id)}&select=id,role_acces,actif`,
      {
        headers: {
          apikey: SERVICE_KEY,
          Authorization: `Bearer ${SERVICE_KEY}`
        }
      }
    );

    if (!response.ok) {
      return res.status(500).json({
        success: false,
        error: "Erreur de vérification"
      });
    }

    const accounts = await response.json();
    const account = accounts[0];

    const allowedRoles = [
      "president",
      "dirigeants",
      "fondateur"
    ];

    if (
      !account ||
      !account.actif ||
      account.role_acces !== data.role ||
      !allowedRoles.includes(account.role_acces)
    ) {
      return res.status(403).json({
        success: false,
        error: "Accès réservé aux dirigeants"
      });
    }

    return res.status(200).json({
      success: true,
      role: account.role_acces
    });

  } catch (error) {
    return res.status(500).json({
      success: false,
      error: "Erreur serveur"
    });
  }
};
