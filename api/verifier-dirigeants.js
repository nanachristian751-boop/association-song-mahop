const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).json({ success: false });
  }

  if (!SUPABASE_URL || !SERVICE_KEY) {
    return res.status(500).json({ success: false });
  }

  try {
    const cookies = (req.headers.cookie || "")
      .split(";")
      .map(item => item.trim());

    const getCookie = name => {
      const item = cookies.find(c => c.startsWith(name + "="));
      return item ? item.substring(name.length + 1) : null;
    };

    // CONNEXION PERSONNELLE DU FONDATEUR
    let authToken = getCookie("acjss_auth");
    let refreshToken = getCookie("acjss_auth_refresh");

    if (authToken) {
      if (!PUBLISHABLE_KEY) {
        return res.status(500).json({ success: false });
      }

      let userResponse = await fetch(
        `${SUPABASE_URL}/auth/v1/user`,
        {
          headers: {
            apikey: PUBLISHABLE_KEY,
            Authorization: `Bearer ${authToken}`
          }
        }
      );

      // Renouvellement du jeton
      if (!userResponse.ok && refreshToken) {
        const refreshResponse = await fetch(
          `${SUPABASE_URL}/auth/v1/token?grant_type=refresh_token`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              apikey: PUBLISHABLE_KEY
            },
            body: JSON.stringify({
              refresh_token: refreshToken
            })
          }
        );

        if (!refreshResponse.ok) {
          return res.status(401).json({ success: false });
        }

        const refreshed = await refreshResponse.json();
        authToken = refreshed.access_token;
        refreshToken = refreshed.refresh_token;

        if (!authToken || !refreshToken) {
          return res.status(401).json({ success: false });
        }

        const maxAge = 7 * 24 * 60 * 60;

        res.setHeader("Set-Cookie", [
          `acjss_auth=${authToken}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`,
          `acjss_auth_refresh=${refreshToken}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`
        ]);

        userResponse = await fetch(
          `${SUPABASE_URL}/auth/v1/user`,
          {
            headers: {
              apikey: PUBLISHABLE_KEY,
              Authorization: `Bearer ${authToken}`
            }
          }
        );
      }

      if (!userResponse.ok) {
        return res.status(401).json({ success: false });
      }

      const user = await userResponse.json();

      if (!user.id) {
        return res.status(401).json({ success: false });
      }

      const roleResponse = await fetch(
        `${SUPABASE_URL}/rest/v1/r%C3%B4les?user_id=eq.${encodeURIComponent(user.id)}&select=r%C3%B4le`,
        {
          headers: {
            apikey: SERVICE_KEY,
            Authorization: `Bearer ${SERVICE_KEY}`
          }
        }
      );

      if (!roleResponse.ok) {
        return res.status(500).json({ success: false });
      }

      const roles = await roleResponse.json();

      if (!roles.some(item => item["rôle"] === "fondateur")) {
        return res.status(403).json({ success: false });
      }

      return res.status(200).json({
        success: true,
        role: "fondateur"
      });
    }

    // ANCIEN SYSTÈME : CODES D'ACCÈS
    const session = getCookie("acjss_session");

    if (!session || !ACCESS_SECRET) {
      return res.status(401).json({ success: false });
    }

    const parts = session.split(".");

    if (parts.length !== 2) {
      return res.status(401).json({ success: false });
    }

    const [payload, signature] = parts;

    const expected = crypto
      .createHmac("sha256", ACCESS_SECRET)
      .update(payload)
      .digest("base64url");

    const signatureBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);

    if (
      signatureBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(signatureBuffer, expectedBuffer)
    ) {
      return res.status(401).json({ success: false });
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    if (!data.exp || data.exp <= Date.now() || !data.access_code_id) {
      return res.status(401).json({ success: false });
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
      return res.status(500).json({ success: false });
    }

    const accounts = await response.json();
    const account = accounts[0];
    const allowedRoles = ["president", "dirigeants", "fondateur"];

    if (
      !account ||
      !account.actif ||
      account.role_acces !== data.role ||
      !allowedRoles.includes(account.role_acces)
    ) {
      return res.status(403).json({ success: false });
    }

    return res.status(200).json({
      success: true,
      role: account.role_acces
    });

  } catch (error) {
    console.error("Erreur verifier-dirigeants:", error);
    return res.status(500).json({ success: false });
  }
};
