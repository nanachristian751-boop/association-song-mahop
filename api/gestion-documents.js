
const crypto = require("crypto");

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const ACCESS_SECRET = process.env.ACJSS_ACCESS_SECRET;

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
    // Vérification de la session
    const cookies = req.headers.cookie || "";

    const session = cookies
      .split(";")
      .map(item => item.trim())
      .find(item => item.startsWith("acjss_session="));

    if (!session) {
      return res.status(401).json({
        error: "Connexion requise"
      });
    }

    const token = session.substring("acjss_session=".length);
    const parts = token.split(".");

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

    // Vérification du code d'accès dans Supabase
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

    const role = account.role_acces;

    // Les adhérents ne peuvent rien modifier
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

    // Suppression réservée au fondateur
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

    // Vérification des informations du document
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
      prive: body.prive === true
    };

    // Ajout
    if (action === "ajouter") {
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

    // Modification
    if (action === "modifier") {
      if (!body.id) {
        return res.status(400).json({
          error: "Identifiant manquant"
        });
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
