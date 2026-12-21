const SUPABASE_URL = process.env.SUPABASE_URL;
const PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ success: false });
  }

  if (!SUPABASE_URL || !PUBLISHABLE_KEY || !SERVICE_KEY) {
    return res.status(500).json({
      success: false,
      error: "Configuration serveur incomplète"
    });
  }

  try {
    const email = String(req.body?.email || "").trim();
    const password = String(req.body?.password || "");

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        error: "Adresse e-mail et mot de passe obligatoires"
      });
    }

    const authResponse = await fetch(
      `${SUPABASE_URL}/auth/v1/token?grant_type=password`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: PUBLISHABLE_KEY
        },
        body: JSON.stringify({ email, password })
      }
    );

    if (!authResponse.ok) {
      const authError = await authResponse.json().catch(() => ({}));
      const diagnostic = authError.error_code || authError.code || authError.error || "erreur_non_precisee";
      console.error("Erreur connexion fondateur:", authResponse.status, diagnostic);
      return res.status(401).json({
        success: false,
        error: "Identifiants incorrects",
        diagnostic
      });
    }

    const authData = await authResponse.json();

    if (!authData.user?.id || !authData.access_token) {
      return res.status(401).json({ success: false });
    }

    const roleResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/r%C3%B4les?user_id=eq.${encodeURIComponent(authData.user.id)}&select=r%C3%B4le`,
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
      return res.status(403).json({
        success: false,
        error: "Accès réservé au fondateur"
      });
    }

    const maxAge = 7 * 24 * 60 * 60;

    res.setHeader("Set-Cookie", [
      `acjss_auth=${authData.access_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`,
      `acjss_auth_refresh=${authData.refresh_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`
    ]);

    return res.status(200).json({
      success: true,
      role: "fondateur"
    });

  } catch (error) {
    return res.status(500).json({ success: false });
  }
};
