const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const PUBLISHABLE_KEY = process.env.SUPABASE_PUBLISHABLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Méthode non autorisée" });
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

    let role = null;

    // NOUVELLE CONNEXION PERSONNELLE DU FONDATEUR
    let authToken = getCookie("acjss_auth");
    let refreshToken = getCookie("acjss_auth_refresh");

    if (authToken) {
      if (!PUBLISHABLE_KEY) {
        return res.status(500).json({
          error: "Configuration de connexion incomplète"
        });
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

      // Renouvellement du jeton expiré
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
          return res.status(401).json({
            error: "Session expirée. Reconnectez-vous."
          });
        }

        const refreshed = await refreshResponse.json();

        authToken = refreshed.access_token;
        refreshToken = refreshed.refresh_token;

        if (!authToken || !refreshToken) {
          return res.status(401).json({
            error: "Renouvellement impossible"
          });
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
        return res.status(401).json({
          error: "Connexion invalide"
        });
      }

      const user = await userResponse.json();

      if (!user.id) {
        return res.status(401).json({
          error: "Utilisateur invalide"
        });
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
        return res.status(500).json({
          error: "Vérification du rôle impossible"
        });
      }

      const roles = await roleResponse.json();

      if (!roles.some(item => item["rôle"] === "fondateur")) {
        return res.status(403).json({
          error: "Accès réservé au fondateur"
        });
      }

      role = "fondateur";

    } else {
      // ANCIEN SYSTÈME : CODES D'ACCÈS
      const session = getCookie("acjss_session");

      if (!session || !ACCESS_SECRET) {
        return res.status(401).json({
          error: "Connexion requise"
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
          error: "Session expirée"
        });
      }

      const codeResponse = await fetch(
        `${SUPABASE_URL}/rest/v1/acjss_codes_acces?id=eq.${encodeURIComponent(data.access_code_id)}&select=id,role_acces,actif`,
        {
          headers: {
            apikey: SERVICE_KEY,
            Authorization: `Bearer ${SERVICE_KEY}`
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
    }

    // LES ADHÉRENTS NE PEUVENT RIEN MODIFIER
    if (
      role !== "president" &&
      role !== "dirigeants" &&
      role !== "fondateur"
    ) {
      return res.status(403).json({
        error: "Droits insuffisants"
      });
    }

    const body = req.body || {};
    const action = body.action;

    const headers = {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`,
      "Content-Type": "application/json",
      Prefer: "return=representation"
    };

    const tableURL = `${SUPABASE_URL}/rest/v1/documents`;

    // PREPARATION SECURISEE DU TELEVERSEMENT
    if (action === "preparer_upload") {
      const mime = typeof body.contentType === "string"
        ? body.contentType.trim().toLowerCase()
        : "";

      const formats = {
        "application/pdf": ["pdf", "acjss-documents-prives"],
        "image/jpeg": ["jpg", "acjss-medias"],
        "image/png": ["png", "acjss-medias"],
        "image/webp": ["webp", "acjss-medias"],
        "image/gif": ["gif", "acjss-medias"],
        "video/mp4": ["mp4", "acjss-medias"],
        "video/webm": ["webm", "acjss-medias"],
        "audio/mpeg": ["mp3", "acjss-medias"],
        "audio/mp4": ["m4a", "acjss-medias"],
        "audio/ogg": ["ogg", "acjss-medias"],
        "audio/wav": ["wav", "acjss-medias"]
      };

      if (!formats[mime]) {
        return res.status(400).json({
          error: "Format de fichier non autorisé"
        });
      }

      const [extension, bucket] = formats[mime];
      const chemin = `documents/${crypto.randomUUID()}.${extension}`;
      const cheminEncode = chemin.split("/").map(encodeURIComponent).join("/");

      const uploadResponse = await fetch(
        `${SUPABASE_URL}/storage/v1/object/upload/sign/${bucket}/${cheminEncode}`,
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
          error: "Impossible de préparer le téléversement"
        });
      }

      return res.status(200).json({
        success: true,
        bucket,
        chemin,
        token: uploadData.token,
        uploadUrl: `${SUPABASE_URL}/storage/v1/object/upload/sign/${bucket}/${cheminEncode}?token=${encodeURIComponent(uploadData.token)}`
      });
    }

    // SUPPRESSION RÉSERVÉE AU FONDATEUR
    if (action === "supprimer") {
      if (role !== "fondateur") {
        return res.status(403).json({
          error: "Seul le fondateur peut supprimer"
        });
      }

      if (!body.id) {
        return res.status(400).json({
          error: "Identifiant manquant"
        });
      }

      const response = await fetch(
        `${tableURL}?id=eq.${encodeURIComponent(body.id)}`,
        {
          method: "DELETE",
          headers
        }
      );

      if (!response.ok) {
        return res.status(500).json({
          error: "Suppression impossible"
        });
      }

      return res.status(200).json({
        success: true,
        message: "Document supprimé"
      });
    }

    // VÉRIFICATION DES INFORMATIONS DU DOCUMENT
    const titre = typeof body.titre === "string"
      ? body.titre.trim()
      : "";

    const categorie = typeof body.categorie === "string"
      ? body.categorie.trim()
      : "";

    const type_document =
      typeof body.type_document === "string"
        ? body.type_document.trim()
        : "";

    if (!titre || !categorie || !type_document) {
      return res.status(400).json({
        error: "Titre, catégorie et type obligatoires"
      });
    }

    const document = {
      titre,
      categorie,
      type_document,
      description:
        typeof body.description === "string"
          ? body.description.trim()
          : "",
      fichier_url:
        typeof body.fichier_url === "string"
          ? body.fichier_url.trim()
          : "",
      bucket_stockage:
        typeof body.bucket_stockage === "string"
          ? body.bucket_stockage.trim()
          : "",
      prive: body.prive === true
    };

    const categoriesAutorisees = [
      "Documents administratifs",
      "Règlement intérieur",
      "Réunions et comptes rendus",
      "Formations et vidéos",
      "Activités de l'association",
      "Actualités sportives",
      "Histoire de l'ACJSS",
      "Galerie photos et vidéos",
      "Calendrier des événements",
      "Annonces et communiqués"
    ];

    const typesAutorises = ["PDF", "Image", "Vidéo", "Audio", "Lien", "Autre"];
    const bucketsAutorises = ["acjss-documents-prives", "acjss-medias"];

    if (!titre || !categoriesAutorisees.includes(categorie) ||
        !typesAutorises.includes(type_document)) {
      return res.status(400).json({
        error: "Titre, catégorie ou type de document invalide"
      });
    }

    if (document.fichier_url) {
      if (/^https:\/\//i.test(document.fichier_url)) {
        try {
          const url = new URL(document.fichier_url);
          if (url.protocol !== "https:" || document.bucket_stockage || document.prive) {
            throw new Error("Lien interdit");
          }
        } catch {
          return res.status(400).json({
            error: "Lien HTTPS invalide ou interdit pour un document privé"
          });
        }
      } else {
        const cheminValide = /^documents\/[a-f0-9-]+\.(pdf|jpg|png|webp|gif|mp4|webm|mp3|m4a|ogg|wav)$/i.test(document.fichier_url);
        if (!cheminValide || !bucketsAutorises.includes(document.bucket_stockage)) {
          return res.status(400).json({
            error: "Fichier ou espace de stockage non autorisé"
          });
        }
      }
    } else if (document.bucket_stockage) {
      return res.status(400).json({
        error: "Espace de stockage indiqué sans fichier"
      });
    }

    function verifierCorrespondanceType(doc) {
      const regles = {
        "PDF": { extensions: [".pdf"], bucket: "acjss-documents-prives" },
        "Image": { extensions: [".jpg", ".png", ".webp", ".gif"], bucket: "acjss-medias" },
        "Vidéo": { extensions: [".mp4", ".webm"], bucket: "acjss-medias" },
        "Audio": { extensions: [".mp3", ".m4a", ".ogg", ".wav"], bucket: "acjss-medias" }
      };

      if (doc.type_document === "Lien") {
        return /^https:\/\//i.test(doc.fichier_url) && !doc.bucket_stockage && !doc.prive
          ? null : "Un lien doit être une adresse HTTPS sans bucket";
      }
      if (doc.type_document === "Autre") {
        return !doc.fichier_url && !doc.bucket_stockage
          ? null : "Le type Autre ne permet pas de fichier téléversé";
      }
      if (!doc.fichier_url) return "Un fichier est obligatoire";

      const regle = regles[doc.type_document];
      const extension = doc.fichier_url.toLowerCase().match(/\.[a-z0-9]+$/)?.[0] || "";
      if (!regle || !regle.extensions.includes(extension) ||
          doc.bucket_stockage !== regle.bucket) {
        return "Le type, l'extension ou le stockage ne correspond pas";
      }
      return null;
    }

    // AJOUT
    if (action === "ajouter") {
      const erreurType = verifierCorrespondanceType(document);
      if (erreurType) {
        return res.status(400).json({ error: erreurType });
      }

      const response = await fetch(tableURL, {
        method: "POST",
        headers,
        body: JSON.stringify(document)
      });

      if (!response.ok) {
        return res.status(500).json({
          error: "Ajout impossible"
        });
      }

      return res.status(201).json({
        success: true,
        message: "Document ajouté",
        document: (await response.json())[0]
      });
    }

    // MODIFICATION
    if (action === "modifier") {
      if (!body.id) {
        return res.status(400).json({
          error: "Identifiant manquant"
        });
      }

      // CONSERVATION DU FICHIER EXISTANT
      const ancienneReponse = await fetch(
        tableURL + "?id=eq." + encodeURIComponent(body.id) + "&select=fichier_url,bucket_stockage,prive",
        { headers }
      );

      if (!ancienneReponse.ok) {
        return res.status(500).json({ error: "Impossible de vérifier le fichier existant" });
      }

      const anciensDocuments = await ancienneReponse.json();
      if (!anciensDocuments.length) {
        return res.status(404).json({ error: "Document introuvable" });
      }

      if (!document.fichier_url) {
        document.fichier_url = anciensDocuments[0].fichier_url || "";
      }
      if (!document.bucket_stockage) {
        document.bucket_stockage = anciensDocuments[0].bucket_stockage || "";
      }
      if (typeof body.prive !== "boolean") {
        document.prive = anciensDocuments[0].prive === true;
      }

      const erreurType = verifierCorrespondanceType(document);
      if (erreurType) {
        return res.status(400).json({ error: erreurType });
      }

      const response = await fetch(
        `${tableURL}?id=eq.${encodeURIComponent(body.id)}`,
        {
          method: "PATCH",
          headers,
          body: JSON.stringify(document)
        }
      );

      if (!response.ok) {
        return res.status(500).json({
          error: "Modification impossible"
        });
      }

      return res.status(200).json({
        success: true,
        message: "Document modifié",
        document: (await response.json())[0]
      });
    }

    return res.status(400).json({
      error: "Action inconnue"
    });

  } catch (error) {
    return res.status(500).json({
      error: "Erreur serveur"
    });
  }
};
