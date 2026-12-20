module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ success: false });
  }

  res.setHeader("Set-Cookie", [
    "acjss_auth=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    "acjss_auth_refresh=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    "acjss_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
  ]);

  return res.status(200).json({ success: true });
};
