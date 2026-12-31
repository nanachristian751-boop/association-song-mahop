const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).json({
      success: false,
      error: "Méthode non autorisée"
    });
  }

  if (!SUPABASE_URL || !SERVICE_KEY) {
    return res.status(500).json({
      success: false,
      error: "Configuration serveur incomplète"
    });
  }

  const headers = {
    apikey: SERVICE_KEY,
    Authorization: `Bearer ${SERVICE_KEY}`,
    "Content-Type": "application/json"
  };

  try {
    const url =
      `${SUPABASE_URL}/rest/v1/actualites` +
      "?select=id,created_at,titre,contenu,image_url,video_url,type" +
      "&order=created_at.desc";

    const response = await fetch(url, { headers });

    if (!response.ok) {
      const details = await response.text();
      console.error("Erreur lecture table actualites :", response.status, details);
      return res.status(500).json({
        success: false,
        error: "Chargement des actualités impossible"
      });
    }

    const actualites = await response.json();

    // Créer un lien temporaire pour un média stocké
    async function obtenirLienMedia(chemin) {
      if (!chemin) return null;

      if (
        typeof chemin !== "string" ||
        !chemin.startsWith("actualites/")
      ) {
        return null;
      }

      const cheminEncode = chemin
        .split("/")
        .map(encodeURIComponent)
        .join("/");

      const signatureResponse = await fetch(
        `${SUPABASE_URL}/storage/v1/object/sign/acjss-medias/${cheminEncode}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            expiresIn: 300
          })
        }
      );

      if (!signatureResponse.ok) {
        return null;
      }

      const signature = await signatureResponse.json();

      if (!signature.signedURL) {
        return null;
      }

      if (signature.signedURL.startsWith("http")) {
        return signature.signedURL;
      }

      const cheminURL = signature.signedURL.startsWith("/storage/v1/")
        ? signature.signedURL
        : "/storage/v1" + (signature.signedURL.startsWith("/") ? signature.signedURL : "/" + signature.signedURL);

      return `${SUPABASE_URL}${cheminURL}`;
    }

    // Transformer les chemins en liens temporaires
    const actualitesAvecMedias = await Promise.all(
      actualites.map(async actualite => ({
        ...actualite,
        image_url: await obtenirLienMedia(actualite.image_url),
        video_url: await obtenirLienMedia(actualite.video_url)
      }))
    );

    return res.status(200).json({
      success: true,
      actualites: actualitesAvecMedias
    });

  } catch (erreur) {
    return res.status(500).json({
      success: false,
      error: "Erreur serveur"
    });
  }
};
