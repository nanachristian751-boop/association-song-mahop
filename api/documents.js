
const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return res.status(405).json({
      error: "Méthode non autorisée"
    });
  }

  if (!SUPABASE_URL || !SERVICE_KEY) {
    return res.status(500).json({
      error: "Configuration serveur incomplète"
    });
  }

  try {
    const cookies = (req.headers.cookie || "")
      .split(";")
      .map(item => item.trim());

    const getCookie = name => {
      const item = cookies.find(c => c.startsWith(name + "="));
      return item ? item.substring(name.length + 1) : null;
    };

    let role = "";
    let estDirigeant = false;

    // NOUVELLE CONNEXION PERSONNELLE DU FONDATEUR
    let authToken = getCookie("acjss_auth");
    let refreshToken = getCookie("acjss_auth_refresh");

    if (authToken) {
      if (!PUBLISHABLE_KEY) {
        return res.status(500).json({
          error: "Configuration serveur incomplète"
        });
      }

      let userResponse = await fetch(
        SUPABASE_URL + "/auth/v1/user",
        {
          headers: {
            apikey: PUBLISHABLE_KEY,
            Authorization: "Bearer " + authToken
          }
        }
      );

      // Renouvellement du jeton si nécessaire
      if (!userResponse.ok && refreshToken) {
        const refreshResponse = await fetch(
          SUPABASE_URL + "/auth/v1/token?grant_type=refresh_token",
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
          return res.status(401).json({
            error: "Session expirée"
          });
        }

        const refreshed = await refreshResponse.json();

        authToken = refreshed.access_token;
        refreshToken = refreshed.refresh_token;

        if (!authToken || !refreshToken) {
          return res.status(401).json({
            error: "Session expirée"
          });
        }

        const maxAge = 7 * 24 * 60 * 60;

        res.setHeader("Set-Cookie", [
          "acjss_auth=" + authToken + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + maxAge,
          "acjss_auth_refresh=" + refreshToken + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + maxAge
        ]);

        userResponse = await fetch(
          SUPABASE_URL + "/auth/v1/user",
          {
            headers: {
              apikey: PUBLISHABLE_KEY,
              Authorization: "Bearer " + authToken
            }
          }
        );
      }

      if (!userResponse.ok) {
        return res.status(401).json({
          error: "Connexion requise"
        });
      }

      const user = await userResponse.json();

      if (!user.id) {
        return res.status(401).json({
          error: "Compte invalide"
        });
      }

      const roleResponse = await fetch(
        SUPABASE_URL + "/rest/v1/r%C3%B4les?user_id=eq." +
        encodeURIComponent(user.id) + "&select=r%C3%B4le",
        {
          headers: {
            apikey: SERVICE_KEY,
            Authorization: "Bearer " + SERVICE_KEY
          }
        }
      );

      if (!roleResponse.ok) {
        return res.status(500).json({
          error: "Erreur de vérification des droits"
        });
      }

      const roles = await roleResponse.json();

      if (!roles.some(item => item["rôle"] === "fondateur")) {
        return res.status(403).json({
          error: "Accès réservé au fondateur"
        });
      }

      role = "fondateur";
      estDirigeant = true;

    } else {
      // ANCIEN SYSTÈME : CODES D'ACCÈS
      const session = getCookie("acjss_session");

      if (!session || !ACCESS_SECRET) {
        return res.status(401).json({
          error: "Session absente"
        });
      }

      const parts = session.split(".");

      if (parts.length !== 2) {
        return res.status(401).json({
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
          error: "Session expirée ou invalide"
        });
      }

      const codeResponse = await fetch(
        SUPABASE_URL + "/rest/v1/acjss_codes_acces?id=eq." +
        encodeURIComponent(data.access_code_id) +
        "&select=id,role_acces,actif",
        {
          headers: {
            apikey: SERVICE_KEY,
            Authorization: "Bearer " + SERVICE_KEY
          }
        }
      );

      if (!codeResponse.ok) {
        return res.status(500).json({
          error: "Erreur de vérification des droits"
        });
      }

      const codes = await codeResponse.json();
      const account = codes[0];

      if (
        !account ||
        !account.actif ||
        account.role_acces !== data.role
      ) {
        return res.status(403).json({
          error: "Accès refusé"
        });
      }

      role = account.role_acces;

      const rolesDirigeants = [
        "president",
        "dirigeants",
        "fondateur"
      ];

      estDirigeant = rolesDirigeants.includes(role);
    }

    const documentsResponse = await fetch(
      `${SUPABASE_URL}/rest/v1/documents?select=id,titre,description,type_document,categorie,created_at,prive,fichier_url,bucket_stockage&order=created_at.desc`,
      {
        headers: {
          apikey: SERVICE_KEY,
          Authorization: `Bearer ${SERVICE_KEY}`
        }
      }
    );

    if (!documentsResponse.ok) {
      return res.status(500).json({
        error: "Impossible de charger les documents"
      });
    }

    const documents = await documentsResponse.json();

    const bucketsAutorises = [
      "acjss-documents-prives",
      "acjss-medias"
    ];

    const documentsSecurises = await Promise.all(
      documents.map(async (document) => {
        if (document.prive === true && !estDirigeant) {
          return null;
        }

        const chemin = document.fichier_url;
        const bucket = document.bucket_stockage;

        let url = null;

        // Fichiers stockés dans Supabase :
        // création d'un lien temporaire de 5 minutes.
        if (
          bucketsAutorises.includes(bucket) &&
          chemin &&
          !chemin.startsWith("http://") &&
          !chemin.startsWith("https://") &&
          !chemin.startsWith("/")
        ) {
          const cheminEncode = chemin
            .split("/")
            .map(part => encodeURIComponent(part))
            .join("/");

          const signedResponse = await fetch(
            `${SUPABASE_URL}/storage/v1/object/sign/${bucket}/${cheminEncode}`,
            {
              method: "POST",
              headers: {
                apikey: SERVICE_KEY,
                Authorization: `Bearer ${SERVICE_KEY}`,
                "Content-Type": "application/json"
              },
              body: JSON.stringify({
                expiresIn: 300
              })
            }
          );

          if (signedResponse.ok) {
            const signedData = await signedResponse.json();

            if (signedData.signedURL) {
              url = signedData.signedURL.startsWith("http")
                ? signedData.signedURL
                : signedData.signedURL.startsWith("/storage/v1/")
                  ? `${SUPABASE_URL}${signedData.signedURL}`
                  : `${SUPABASE_URL}/storage/v1${signedData.signedURL.startsWith("/") ? "" : "/"}${signedData.signedURL}`;
            }
          }
        }

        // Les liens externes HTTPS sont acceptés
        // uniquement pour les documents non privés.
        if (
          !url &&
          !document.prive &&
          chemin
        ) {
          try {
            const adresse = new URL(chemin);

            if (adresse.protocol === "https:") {
              url = adresse.href;
            }
          } catch (error) {
            url = null;
          }
        }

        const {
          fichier_url,
          bucket_stockage,
          ...infos
        } = document;

        const resultat = {
          ...infos,
          url
        };

        // Seuls les dirigeants reçoivent le chemin original,
        // nécessaire pour modifier un document.
        if (estDirigeant) {
          resultat.fichier_url = chemin;
          resultat.bucket_stockage = bucket;
        }

        return resultat;
      })
    );

    return res.status(200).json({
      success: true,
      role,
      documents: documentsSecurises.filter(Boolean)
    });

  } catch (error) {
    return res.status(500).json({
      error: "Erreur serveur"
    });
  }
};
