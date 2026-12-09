import express, { Request, Response, NextFunction } from 'express';
import mysql from 'mysql2/promise';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';
import rateLimit from 'express-rate-limit';
import cors from 'cors';
import crypto from 'crypto';
import dotenv from 'dotenv';

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());

// MySQL Connection Pool
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
});

// Email Transporter
const mailer = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT),
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
});

// Rate Limiter to protect registration & reset endpoints from abuse
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: { error: 'Too many requests. Try again in 15 minutes.' },
});

interface AuthRequest extends Request {
  userId?: number;
}

// JWT Middleware
const authenticate = (req: AuthRequest, res: Response, next: NextFunction) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET!) as { userId: number };
    req.userId = decoded.userId;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
};

// 1. Protected Self-Registration (Sends 6-digit email verification code)
app.post('/api/auth/register', authLimiter, async (req: Request, res: Response) => {
  const { email, password } = req.body;
  if (!email || !password || password.length < 8) {
    return res.status(400).json({ error: 'Valid email and 8+ char password required.' });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const code = Math.floor(100000 + Math.random() * 900000).toString();

    await pool.execute(
      'INSERT INTO users (email, password_hash, verification_code) VALUES (?, ?, ?)',
      [email.toLowerCase(), hash, code]
    );

    await mailer.sendMail({
      from: process.env.SMTP_USER,
      to: email,
      subject: 'Verify Your PhoneBook Account',
      text: `Your verification code is: ${code}`,
    });

    res.status(201).json({ message: 'Verification code sent to email.' });
  } catch (err: any) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Email already registered.' });
    }
    res.status(500).json({ error: 'Server error during registration.' });
  }
});

// 2. Verify Registration Code
app.post('/api/auth/verify', authLimiter, async (req: Request, res: Response) => {
  const { email, code } = req.body;
  const [rows]: any = await pool.execute(
    'SELECT id FROM users WHERE email = ? AND verification_code = ?',
    [email.toLowerCase(), code]
  );

  if (!rows.length) return res.status(400).json({ error: 'Invalid verification code.' });

  await pool.execute(
    'UPDATE users SET is_verified = TRUE, verification_code = NULL WHERE id = ?',
    [rows[0].id]
  );
  res.json({ message: 'Account verified. You may now log in.' });
});

// 3. Login
app.post('/api/auth/login', authLimiter, async (req: Request, res: Response) => {
  const { email, password } = req.body;
  const [rows]: any = await pool.execute('SELECT * FROM users WHERE email = ?', [email.toLowerCase()]);
  const user = rows[0];

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }
  if (!user.is_verified) {
    return res.status(403).json({ error: 'Please verify your email first.' });
  }

  const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET!, { expiresIn: '7d' });
  res.json({ token });
});

// 4. Request Password Reset (Sends 6-digit OTP)
app.post('/api/auth/forgot-password', authLimiter, async (req: Request, res: Response) => {
  const { email } = req.body;
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const otpHash = crypto.createHash('sha256').update(otp).digest('hex');

  const [result]: any = await pool.execute(
    'UPDATE users SET reset_token_hash = ?, reset_expires = DATE_ADD(NOW(), INTERVAL 15 MINUTE) WHERE email = ?',
    [otpHash, email.toLowerCase()]
  );

  if (result.affectedRows > 0) {
    await mailer.sendMail({
      from: process.env.SMTP_USER,
      to: email,
      subject: 'Password Reset Code',
      text: `Your password reset code is: ${otp}. It expires in 15 minutes.`,
    });
  }
  // Always return generic success to prevent email enumeration
  res.json({ message: 'If the email exists, a reset code was sent.' });
});

// 5. Confirm Password Reset
app.post('/api/auth/reset-password', authLimiter, async (req: Request, res: Response) => {
  const { email, otp, newPassword } = req.body;
  if (!newPassword || newPassword.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }

  const otpHash = crypto.createHash('sha256').update(otp).digest('hex');
  const [rows]: any = await pool.execute(
    'SELECT id FROM users WHERE email = ? AND reset_token_hash = ? AND reset_expires > NOW()',
    [email.toLowerCase(), otpHash]
  );

  if (!rows.length) return res.status(400).json({ error: 'Invalid or expired reset code.' });

  const newHash = await bcrypt.hash(newPassword, 12);
  await pool.execute(
    'UPDATE users SET password_hash = ?, reset_token_hash = NULL, reset_expires = NULL WHERE id = ?',
    [newHash, rows[0].id]
  );

  res.json({ message: 'Password updated successfully.' });
});

// 6. Searchable Contacts Endpoint
app.get('/api/contacts', authenticate, async (req: AuthRequest, res: Response) => {
  const query = `%${(req.query.q as string) || ''}%`;
  const [rows] = await pool.execute(
    `SELECT id, full_name, phone_number, company, email 
     FROM contacts 
     WHERE user_id = ? AND (full_name LIKE ? OR phone_number LIKE ? OR company LIKE ?)
     ORDER BY full_name ASC LIMIT 100`,
    [req.userId, query, query, query]
  );
  res.json(rows);
});

// 7. Add Contact
app.post('/api/contacts', authenticate, async (req: AuthRequest, res: Response) => {
  const { full_name, phone_number, company, email } = req.body;
  if (!full_name || !phone_number) {
    return res.status(400).json({ error: 'Name and phone number are required.' });
  }
  const [result]: any = await pool.execute(
    'INSERT INTO contacts (user_id, full_name, phone_number, company, email) VALUES (?, ?, ?, ?, ?)',
    [req.userId, full_name, phone_number, company || null, email || null]
  );
  res.status(201).json({ id: result.insertId, full_name, phone_number, company, email });
});

app.listen(process.env.PORT, () => console.log(`API running on port ${process.env.PORT}`));
