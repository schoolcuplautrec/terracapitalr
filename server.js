require('dotenv').config();
const express = require('express');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
const nodemailer = require('nodemailer');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname)));

// ─── Supabase (Service Role) ──────────────────────────────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

// ─── Nodemailer ───────────────────────────────────────────────────────────────
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT) || 587,
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

// ─── Stockage temporaire des codes OTP (en mémoire) ──────────────────────────
// Pour la production, utilisez Redis ou une table Supabase
const otpStore = new Map(); // email → { code, expires, userData }

function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString(); // 6 chiffres
}

// ─── ROUTE : Inscription (envoie le code OTP) ─────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { email, password, nom } = req.body;

  if (!email || !password || !nom) {
    return res.status(400).json({ error: 'Champs manquants.' });
  }

  // Vérifie si l'email existe déjà dans Supabase
  const { data: existingUsers } = await supabase
    .from('auth.users') // on passe par l'admin API
    .select('id');

  // Utiliser l'API admin pour vérifier l'existence
  const { data: listData } = await supabase.auth.admin.listUsers();
  const alreadyExists = listData?.users?.some(u => u.email === email);

  if (alreadyExists) {
    return res.status(409).json({ error: 'Cet email est déjà utilisé.' });
  }

  // Générer et stocker le code OTP (valable 10 minutes)
  const code = generateOTP();
  const expires = Date.now() + 10 * 60 * 1000;
  otpStore.set(email, { code, expires, userData: { email, password, nom } });

  // Envoyer l'email avec le code
  try {
    await transporter.sendMail({
      from: process.env.EMAIL_FROM,
      to: email,
      subject: '🎓 Votre code de vérification – Révision BAC',
      html: `
        <div style="font-family: Georgia, serif; max-width: 480px; margin: 0 auto; padding: 40px 20px; background: #fafaf8; border-radius: 12px;">
          <h2 style="color: #1a1a2e; font-size: 24px; margin-bottom: 8px;">Bienvenue, ${nom} !</h2>
          <p style="color: #555; font-size: 15px; line-height: 1.6;">
            Voici votre code de confirmation pour créer votre compte sur <strong>Révision BAC Français</strong>.
          </p>
          <div style="background: #1a1a2e; color: #f5c842; font-size: 36px; font-weight: bold; letter-spacing: 12px; text-align: center; padding: 24px; border-radius: 10px; margin: 28px 0;">
            ${code}
          </div>
          <p style="color: #888; font-size: 13px;">
            Ce code est valable <strong>10 minutes</strong>. Ne le partagez à personne.
          </p>
          <hr style="border: none; border-top: 1px solid #e0e0e0; margin: 24px 0;">
          <p style="color: #aaa; font-size: 12px;">Si vous n'avez pas demandé ce code, ignorez cet email.</p>
        </div>
      `,
    });

    res.json({ success: true, message: 'Code envoyé par email.' });
  } catch (err) {
    console.error('Erreur envoi email:', err);
    res.status(500).json({ error: "Impossible d'envoyer l'email." });
  }
});

// ─── ROUTE : Vérification du code OTP ─────────────────────────────────────────
app.post('/api/verify-otp', async (req, res) => {
  const { email, code } = req.body;

  if (!email || !code) {
    return res.status(400).json({ error: 'Email et code requis.' });
  }

  const entry = otpStore.get(email);

  if (!entry) {
    return res.status(400).json({ error: 'Aucun code trouvé pour cet email.' });
  }

  if (Date.now() > entry.expires) {
    otpStore.delete(email);
    return res.status(400).json({ error: 'Code expiré. Recommencez l\'inscription.' });
  }

  if (entry.code !== code.trim()) {
    return res.status(400).json({ error: 'Code incorrect.' });
  }

  // Code valide → créer l'utilisateur dans Supabase
  const { email: userEmail, password, nom } = entry.userData;

  const { data, error } = await supabase.auth.admin.createUser({
    email: userEmail,
    password: password,
    email_confirm: true, // compte directement confirmé
    user_metadata: { nom },
  });

  if (error) {
    console.error('Erreur Supabase:', error);
    return res.status(500).json({ error: 'Erreur lors de la création du compte.' });
  }

  otpStore.delete(email);

  res.json({ success: true, message: 'Compte créé avec succès !', user: { id: data.user.id, email: data.user.email } });
});

// ─── ROUTE : Connexion ────────────────────────────────────────────────────────
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;

  const { data, error } = await supabase.auth.signInWithPassword({ email, password });

  if (error) {
    return res.status(401).json({ error: 'Email ou mot de passe incorrect.' });
  }

  res.json({ success: true, session: data.session, user: data.user });
});

// ─── ROUTE : Renvoi du code OTP ───────────────────────────────────────────────
app.post('/api/resend-otp', async (req, res) => {
  const { email } = req.body;
  const entry = otpStore.get(email);

  if (!entry) {
    return res.status(400).json({ error: 'Aucune inscription en cours pour cet email.' });
  }

  const code = generateOTP();
  entry.code = code;
  entry.expires = Date.now() + 10 * 60 * 1000;
  otpStore.set(email, entry);

  try {
    await transporter.sendMail({
      from: process.env.EMAIL_FROM,
      to: email,
      subject: '🎓 Nouveau code de vérification – Révision BAC',
      html: `
        <div style="font-family: Georgia, serif; max-width: 480px; margin: 0 auto; padding: 40px 20px; background: #fafaf8;">
          <h2 style="color: #1a1a2e;">Nouveau code demandé</h2>
          <div style="background: #1a1a2e; color: #f5c842; font-size: 36px; font-weight: bold; letter-spacing: 12px; text-align: center; padding: 24px; border-radius: 10px; margin: 28px 0;">
            ${code}
          </div>
          <p style="color: #888; font-size: 13px;">Valable 10 minutes.</p>
        </div>
      `,
    });

    res.json({ success: true, message: 'Nouveau code envoyé.' });
  } catch (err) {
    res.status(500).json({ error: "Impossible d'envoyer l'email." });
  }
});

// ─── Démarrage ────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✅ Serveur lancé sur http://localhost:${PORT}`));
