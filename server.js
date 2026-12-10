require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = process.env.JWT_SECRET || 'your_super_secret_jwt_key';

// MySQL Connection Pool
const db = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASS || '',
  database: 'phonebook_db',
});

// Email Transporter (Configure with your SMTP / Gmail App Password)
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

const generateOTP = () => Math.floor(100000 + Math.random() * 900000).toString();

// Middleware: Verify JWT
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access denied' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// 1. Protected Self-Registration (Sends OTP)
app.post('/api/register', async (req, res) => {
  const { email, password } = req.body;
  try {
    const hash = await bcrypt.hash(password, 10);
    const otp = generateOTP();
    const expires = new Date(Date.now() + 15 * 60000); // 15 mins

    await db.execute(
      'INSERT INTO users (email, password_hash, otp_code, otp_expires) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE password_hash=?, otp_code=?, otp_expires=?, is_verified=FALSE',
      [email, hash, otp, expires, hash, otp, expires]
    );

    await transporter.sendMail({
      to: email,
      subject: 'Verify Your PhoneBook Account',
      text: `Your verification code is: ${otp}. It expires in 15 minutes.`,
    });

    res.json({ message: 'OTP sent to email for verification.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Verify Registration OTP
app.post('/api/verify-registration', async (req, res) => {
  const { email, otp } = req.body;
  try {
    const [rows] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
    const user = rows[0];

    if (!user || user.otp_code !== otp || new Date() > new Date(user.otp_expires)) {
      return res.status(400).json({ error: 'Invalid or expired OTP' });
    }

    await db.execute('UPDATE users SET is_verified = TRUE, otp_code = NULL, otp_expires = NULL WHERE id = ?', [user.id]);
    res.json({ message: 'Account verified! You can now log in.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. Login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const [rows] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
    const user = rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    if (!user.is_verified) {
      return res.status(403).json({ error: 'Please verify your email first' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 4. Forgot Password (Sends Reset OTP)
app.post('/api/forgot-password', async (req, res) => {
  const { email } = req.body;
  try {
    const [rows] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
    if (rows.length === 0) return res.status(404).json({ error: 'User not found' });

    const otp = generateOTP();
    const expires = new Date(Date.now() + 15 * 60000);

    await db.execute('UPDATE users SET otp_code = ?, otp_expires = ? WHERE email = ?', [otp, expires, email]);

    await transporter.sendMail({
      to: email,
      subject: 'Password Reset Code',
      text: `Your password reset code is: ${otp}.`,
    });

    res.json({ message: 'Password reset code sent to your email.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 5. Reset Password
app.post('/api/reset-password', async (req, res) => {
  const { email, otp, newPassword } = req.body;
  try {
    const [rows] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
    const user = rows[0];

    if (!user || user.otp_code !== otp || new Date() > new Date(user.otp_expires)) {
      return res.status(400).json({ error: 'Invalid or expired OTP' });
    }

    const hash = await bcrypt.hash(newPassword, 10);
    await db.execute('UPDATE users SET password_hash = ?, otp_code = NULL, otp_expires = NULL WHERE id = ?', [hash, user.id]);
    res.json({ message: 'Password updated successfully.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 6. Searchable Contacts (GET)
app.get('/api/contacts', authenticateToken, async (req, res) => {
  const search = req.query.q || '';
  try {
    const [rows] = await db.execute(
      'SELECT * FROM contacts WHERE user_id = ? AND (full_name LIKE ? OR phone_number LIKE ?) ORDER BY full_name ASC',
      [req.user.id, `%${search}%`, `%${search}%`]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 7. Add Contact (POST)
app.post('/api/contacts', authenticateToken, async (req, res) => {
  const { full_name, phone_number, email } = req.body;
  try {
    const [result] = await db.execute(
      'INSERT INTO contacts (user_id, full_name, phone_number, email) VALUES (?, ?, ?, ?)',
      [req.user.id, full_name, phone_number, email]
    );
    res.json({ id: result.insertId, full_name, phone_number, email });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 8. Delete Contact (DELETE)
app.delete('/api/contacts/:id', authenticateToken, async (req, res) => {
  try {
    await db.execute('DELETE FROM contacts WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);
    res.json({ message: 'Deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(3000, () => console.log('Server running on port 3000'));
