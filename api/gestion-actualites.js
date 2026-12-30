const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

module.exports = async (req, res) => {
  if (req.method !== "POST") {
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

  const headers = {
    apikey: SERVICE_KEY,
    Authorization: `Bearer ${SERVICE_KEY}`,
    "Content-Type": "application/json",
    Prefer: "return=representation"
  };

  const cookies = (req.headers.cookie || "")
    .split(";")
    .map(item => item.trim());

  const getCookie = name => {
    const item = cookies.find(c => c.startsWith(name + "="));
    return item ? item.substring(name.length + 1) : null;
  };

  try {
    let role = null;

    // Vérification de la session personnelle du fondateur
    let authToken = getCookie("acjss_auth");
    const refreshToken = getCookie("acjss_auth_refresh");

    if (authToken) {
      let userResponse = await fetch(
        `${SUPABASE_URL}/auth/v1/user`,
        {
          headers: {
            apikey: PUBLISHABLE_KEY || SERVICE_KEY,
            Authorization: `Bearer ${authToken}`
          }
        }
      );

      // Renouvellement éventuel de la session du fondateur
      if (!userResponse.ok && refreshToken && PUBLISHABLE_KEY) {
        const refreshResponse = await fetch(
          `${SUPABASE_URL}/auth/v1/token?grant_type=refresh_token`,
          {
            method: "POST",
            headers: {
              apikey: PUBLISHABLE_KEY,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              refresh_token: refreshToken
            })
          }
        );

        if (refreshResponse.ok) {
          const refreshed = await refreshResponse.json();

          if (refreshed.access_token && refreshed.refresh_token) {
            authToken = refreshed.access_token;

            const maxAge = 7 * 24 * 60 * 60;

            res.setHeader("Set-Cookie", [
              `acjss_auth=${refreshed.access_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`,
              `acjss_auth_refresh=${refreshed.refresh_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`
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
        }
      }

      if (userResponse.ok) {
        const user = await userResponse.json();

        const roleResponse = await fetch(
          `${SUPABASE_URL}/rest/v1/r%C3%B4les?user_id=eq.${encodeURIComponent(user.id)}&select=r%C3%B4le`,
          { headers }
        );

        if (roleResponse.ok) {
          const roles = await roleResponse.json();

          if (roles.some(item => item["rôle"] === "fondateur")) {
            role = "fondateur";
          }
        }
      }
    }

    // Vérification de la session par code des dirigeants
    if (!role) {
      const session = getCookie("acjss_session");

      if (!session) {
        return res.status(401).json({
          success: false,
          error: "Accès refusé. Veuillez vous reconnecter."
        });
      }

      const parts = session.split(".");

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

      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return res.status(401).json({
          success: false,
          error: "Signature de session invalide"
        });
      }

      let data;

      try {
        data = JSON.parse(
          Buffer.from(payload, "base64url").toString("utf8")
        );
      } catch {
        return res.status(401).json({
          success: false,
          error: "Session invalide"
        });
      }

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

      const codeResponse = await fetch(
        `${SUPABASE_URL}/rest/v1/acjss_codes_acces?id=eq.${encodeURIComponent(data.access_code_id)}&select=id,role_acces,actif`,
        { headers }
      );

      if (!codeResponse.ok) {
        return res.status(500).json({
          success: false,
          error: "Vérification des accès impossible"
        });
      }

      const codes = await codeResponse.json();
      const account = codes[0];

      if (
        !account ||
        !account.actif ||
        account.role_acces !== data.role ||
        !["president", "dirigeants", "fondateur"].includes(account.role_acces)
      ) {
        return res.status(403).json({
          success: false,
          error: "Accès non autorisé"
        });
      }

      role = account.role_acces;
    }

    const body = req.body || {};
    const action = body.action;

    // Préparer l'envoi d'une photo ou d'une vidéo
    if (action === "preparer_upload") {
      const formats = {
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/webp": "webp",
        "image/gif": "gif",
        "video/mp4": "mp4",
        "video/webm": "webm"
      };

      const extension = formats[body.contentType];

      if (!extension) {
        return res.status(400).json({
          success: false,
          error: "Format de photo ou vidéo non autorisé"
        });
      }

      const chemin = `actualites/${crypto.randomUUID()}.${extension}`;
      const cheminEncode = chemin
        .split("/")
        .map(encodeURIComponent)
        .join("/");

      const uploadResponse = await fetch(
        `${SUPABASE_URL}/storage/v1/object/upload/sign/acjss-medias/${cheminEncode}`,
        {
          method: "POST",
          headers: {
            apikey: SERVICE_KEY,
            Authorization: `Bearer ${SERVICE_KEY}`,
            "x-upsert": "false"
          }
        }
      );

      const uploadData = await uploadResponse.json();

      if (!uploadResponse.ok || !uploadData.token) {
        return res.status(500).json({
          success: false,
          error: "Préparation de l'envoi du média impossible"
        });
      }

      return res.status(200).json({
        success: true,
        bucket: "acjss-medias",
        chemin,
        token: uploadData.token,
        uploadUrl:
          `${SUPABASE_URL}/storage/v1/object/upload/sign/acjss-medias/${cheminEncode}?token=${encodeURIComponent(uploadData.token)}`
      });
    }

    // Vérification des chemins de médias
    const cheminValide = (chemin, type) => {
      if (chemin === null || chemin === undefined || chemin === "") {
        return true;
      }

      if (typeof chemin !== "string" || !chemin.startsWith("actualites/")) {
        return false;
      }

      const extension = chemin.split(".").pop().toLowerCase();

      const images = ["jpg", "jpeg", "png", "webp", "gif"];
      const videos = ["mp4", "webm"];

      return type === "image"
        ? images.includes(extension)
        : videos.includes(extension);
    };

    // Ajouter une publication
    if (action === "ajouter") {
      const titre = typeof body.titre === "string" ? body.titre.trim() : "";
      const contenu = typeof body.contenu === "string" ? body.contenu.trim() : "";
      const type = body.type;

      if (!titre || !contenu) {
        return res.status(400).json({
          success: false,
          error: "Le titre et le contenu sont obligatoires"
        });
      }

      if (titre.length > 200 || contenu.length > 20000) {
        return res.status(400).json({
          success: false,
          error: "Le titre ou le contenu est trop long"
        });
      }

      if (!["actualite", "annonce"].includes(type)) {
        return res.status(400).json({
          success: false,
          error: "Type de publication invalide"
        });
      }

      const imageUrl = body.image_url || null;
      const videoUrl = body.video_url || null;

      if (
        !cheminValide(imageUrl, "image") ||
        !cheminValide(videoUrl, "video") ||
        (imageUrl && videoUrl)
      ) {
        return res.status(400).json({
          success: false,
          error: "Média invalide"
        });
      }

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/actualites`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            titre,
            contenu,
            type,
            image_url: imageUrl,
            video_url: videoUrl
          })
        }
      );

      const resultat = await response.json();

      if (!response.ok) {
        return res.status(500).json({
          success: false,
          error: "Publication impossible"
        });
      }

      return res.status(200).json({
        success: true,
        actualite: resultat[0]
      });
    }

    // Modifier une publication
    if (action === "modifier") {
      const id = body.id;
      const titre = typeof body.titre === "string" ? body.titre.trim() : "";
      const contenu = typeof body.contenu === "string" ? body.contenu.trim() : "";
      const type = body.type;

      if (
        typeof id !== "string" ||
        !titre ||
        !contenu ||
        titre.length > 200 ||
        contenu.length > 20000 ||
        !["actualite", "annonce"].includes(type)
      ) {
        return res.status(400).json({
          success: false,
          error: "Informations de modification invalides"
        });
      }

      const ancienResponse = await fetch(
        `${SUPABASE_URL}/rest/v1/actualites?id=eq.${encodeURIComponent(id)}&select=id,image_url,video_url`,
        { headers }
      );

      if (!ancienResponse.ok) {
        return res.status(500).json({
          success: false,
          error: "Lecture de la publication impossible"
        });
      }

      const anciennes = await ancienResponse.json();

      if (!anciennes.length) {
        return res.status(404).json({
          success: false,
          error: "Publication introuvable"
        });
      }

      const ancienne = anciennes[0];
      const imageUrl = body.image_url === undefined
        ? ancienne.image_url
        : body.image_url || null;
      const videoUrl = body.video_url === undefined
        ? ancienne.video_url
        : body.video_url || null;

      if (
        !cheminValide(imageUrl, "image") ||
        !cheminValide(videoUrl, "video") ||
        (imageUrl && videoUrl)
      ) {
        return res.status(400).json({
          success: false,
          error: "Média invalide"
        });
      }

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/actualites?id=eq.${encodeURIComponent(id)}`,
        {
          method: "PATCH",
          headers,
          body: JSON.stringify({
            titre,
            contenu,
            type,
            image_url: imageUrl,
            video_url: videoUrl
          })
        }
      );

      const resultat = await response.json();

      if (!response.ok) {
        return res.status(500).json({
          success: false,
          error: "Modification impossible"
        });
      }

      return res.status(200).json({
        success: true,
        actualite: resultat[0]
      });
    }

    // Supprimer : fondateur uniquement
    if (action === "supprimer") {
      if (role !== "fondateur") {
        return res.status(403).json({
          success: false,
          error: "Seul le fondateur peut supprimer une publication"
        });
      }

      if (typeof body.id !== "string") {
        return res.status(400).json({
          success: false,
          error: "Identifiant de publication invalide"
        });
      }

      const response = await fetch(
        `${SUPABASE_URL}/rest/v1/actualites?id=eq.${encodeURIComponent(body.id)}`,
        {
          method: "DELETE",
          headers
        }
      );

      if (!response.ok) {
        return res.status(500).json({
          success: false,
          error: "Suppression impossible"
        });
      }

      return res.status(200).json({
        success: true
      });
    }

    return res.status(400).json({
      success: false,
      error: "Action inconnue"
    });

  } catch (erreur) {
    return res.status(500).json({
      success: false,
      error: "Erreur serveur"
    });
  }
};
