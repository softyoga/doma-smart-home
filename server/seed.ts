import { createDemoHome, transaction, type Row } from './database.js';
import type { DatabaseSync } from 'node:sqlite';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

function syncPassword(password: string) {
  const salt = randomBytes(16).toString('hex');
  return `scrypt$${salt}$${scryptSync(password, salt, 64).toString('hex')}`;
}

export function seedDatabase(db: DatabaseSync, production: boolean) {
  const adminEmail = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  const adminPassword = process.env.ADMIN_PASSWORD;

  if (production && !adminEmail && !adminPassword) {
    for (const [email, password] of [['admin@doma.local', 'DomaAdmin2026!'], ['alex@doma.local', 'DomaHome2026!']]) {
      const account = db.prepare('SELECT password_hash FROM users WHERE email=?').get(email) as Row | undefined;
      if (!account) continue;
      const [algorithm, salt, key] = String(account.password_hash).split('$');
      if (algorithm === 'scrypt' && salt && key) {
        const expected = Buffer.from(key, 'hex');
        const actual = scryptSync(password, salt, 64);
        if (expected.length === actual.length && timingSafeEqual(expected, actual)) {
          throw new Error(`Production refuses known development credentials for ${email}. Rotate the password in development or use a separate production DB_PATH. No business records were deleted.`);
        }
      }
    }
  }

  const catalog = [
    ['Умная лампа', 'light', null, null],
    ['Климат-контроль', 'climate', null, null],
    ['Температура', 'sensor', 'temp', '°C'],
    ['Влажность', 'sensor', 'humidity', '%'],
    ['CO₂', 'sensor', 'co2', 'ppm'],
    ['Движение', 'sensor', 'motion', ''],
    ['Открытие', 'sensor', 'contact', ''],
    ['Протечка', 'sensor', 'leak', ''],
  ];

  transaction(db, () => {
    if (!(db.prepare('SELECT count(*) n FROM device_types').get() as Row).n) {
      for (const type of catalog) {
        db.prepare('INSERT INTO device_types(name,kind,sensor_metric,unit) VALUES(?,?,?,?)').run(...type);
      }
    }

    for (const [name, severity] of [['system', 'info'], ['device', 'info'], ['scene', 'info'], ['sensor', 'warning'], ['simulation', 'info'], ['security', 'warning']]) {
      db.prepare('INSERT OR IGNORE INTO event_types(name,severity) VALUES(?,?)').run(name, severity);
    }

    const makeUser = (name: string, email: string, password: string, role: string) => {
      if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return;
      const id = Number(
        db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)')
          .run(name, email, syncPassword(password), role).lastInsertRowid
      );
      createDemoHome(db, id, role === 'admin' ? 'Дом администратора' : 'Мой тёплый дом');
    };

    if (!production) {
      makeUser('Администратор', 'admin@doma.local', 'DomaAdmin2026!', 'admin');
      makeUser('Александр', 'alex@doma.local', 'DomaHome2026!', 'user');
    } else if (!(db.prepare("SELECT count(*) n FROM users WHERE role='admin'").get() as Row).n) {
      const { ADMIN_EMAIL: email, ADMIN_PASSWORD: password } = process.env;
      if (!email || !password || password.length < 10 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new Error('First production start requires valid ADMIN_EMAIL and ADMIN_PASSWORD (at least 10 characters).');
      }
      makeUser('Администратор', email.trim().toLowerCase(), password, 'admin');
    }

    if (adminEmail && adminPassword) {
      const existingAdmin = db.prepare('SELECT id FROM users WHERE email=?').get(adminEmail) as Row | undefined;
      if (existingAdmin) {
        db.prepare("UPDATE users SET role='admin', password_hash=? WHERE id=?").run(syncPassword(adminPassword), existingAdmin.id);
      } else {
        const id = Number(
          db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
            .run('Администратор', adminEmail, syncPassword(adminPassword)).lastInsertRowid
        );
        createDemoHome(db, id, 'Дом администратора');
      }
    }
  });
}
