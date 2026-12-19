
const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

function verifyCode(code, stored) {
  const [salt, expected] = (stored || "").split("$");
  if (!salt || !expected) return false;

  const actual = crypto.pbkdf2Sync(
    code, salt, 310000, 32, "sha256"
  ).toString("hex");

  const a = Buffer.from(actual, "hex");
  const b = Buffer.from(expected, "hex");

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Méthode non autorisée"
    });
  }

  if (!SUPABASE_URL || !SERVICE_KEY || !ACCESS_SECRET) {
    return res.status(500).json({
      error: "Configuration serveur incomplète"
    });
  }

  try {
    const code = String(req.body?.code || "");

    if (code.length < 6 || code.length > 128) {
      return res.status(400).json({
        error: "Code invalide"
      });
    }

    const response = await fetch(
      `${SUPABASE_URL}/rest/v1/acjss_codes_acces?select=id,role_acces,code_hash,actif`,
      {
        headers: {
          apikey: SERVICE_KEY,
          Authorization: `Bearer ${SERVICE_KEY}`
        }
      }
    );

    if (!response.ok) {
      return res.status(500).json({
        error: "Erreur de vérification"
      });
    }

    const accounts = await response.json();

    const account = accounts.find(
      item => item.actif && verifyCode(code, item.code_hash)
    );

    if (!account) {
      return res.status(401).json({
        error: "Code incorrect"
      });
    }

    const allowedRoles = [
      "adherent",
      "president",
      "dirigeants",
      "fondateur"
    ];

    if (!allowedRoles.includes(account.role_acces)) {
      return res.status(403).json({
        error: "Rôle non autorisé"
      });
    }

    const payload = Buffer.from(JSON.stringify({
      access_code_id: account.id,
      role: account.role_acces,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000
    })).toString("base64url");

    const signature = crypto
      .createHmac("sha256", ACCESS_SECRET)
      .update(payload)
      .digest("base64url");

    res.setHeader(
      "Set-Cookie",
      `acjss_session=${payload}.${signature}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
    );

    return res.status(200).json({
      success: true,
      role: account.role_acces
    });

  } catch (error) {
    return res.status(500).json({
      error: "Erreur serveur"
    });
  }
};
