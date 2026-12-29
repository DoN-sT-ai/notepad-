import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import db from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const HTML_PATH = path.join(__dirname, 'Local Notepad.html');

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function hashAuthVerifier(verifier) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(verifier, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyAuthVerifier(verifier, stored) {
  const [salt, expectedHex] = String(stored).split(':');
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(verifier, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  }
  return out;
}

function getSessionToken(req) {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const cookies = parseCookies(req);
  return cookies.sid || null;
}

function getAuthenticatedUser(req) {
  const token = getSessionToken(req);
  if (!token) return null;
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.tag, u.role, u.enc_salt AS encSalt, s.expires_at AS expiresAt
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ?`
    )
    .get(token);
  if (!row) return null;
  if (row.expiresAt < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  return {
    id: row.id,
    username: row.username,
    tag: row.tag ?? null,
    role: row.role,
    encSalt: row.encSalt,
    token,
  };
}

function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  db.prepare('INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)').run(
    token,
    userId,
    expiresAt,
    now
  );
  return token;
}

function sessionCookie(token, maxAgeSeconds = Math.floor(SESSION_TTL_MS / 1000)) {
  return `sid=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

function normalizeTag(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/^@+/, '').toLowerCase();
  return /^[a-z0-9_]{3,24}$/.test(cleaned) ? cleaned : null;
}

function isTeamMember(teamId, userId) {
  if (!teamId || !userId) return false;
  return Boolean(
    db.prepare('SELECT 1 FROM team_members WHERE team_id = ? AND user_id = ?').get(teamId, userId)
  );
}

function formatNote(row) {
  return {
    id: row.id,
    userId: row.user_id,
    scope: row.scope,
    teamId: row.team_id ?? null,
    ciphertext: row.ciphertext,
    iv: row.iv,
    salt: row.salt,
    version: row.version,
    updatedAt: row.updated_at,
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const { pathname } = url;
  const method = req.method || 'GET';

  try {
    if (method === 'GET' && pathname === '/') {
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/html; charset=utf-8',
      });
      res.end(html);
      return;
    }

    if (method === 'POST' && pathname === '/api/register') {
      const body = await readJsonBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const authVerifier = typeof body.authVerifier === 'string' ? body.authVerifier : '';
      const encSalt =
        typeof body.encSalt === 'string' && body.encSalt
          ? body.encSalt
          : crypto.randomBytes(16).toString('hex');

      if (!username || username.length > 64 || !authVerifier) {
        sendJson(res, 400, { error: 'Invalid username or authVerifier' });
        return;
      }

      const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
      if (existing) {
        sendJson(res, 409, { error: 'Username already exists' });
        return;
      }

      const id = crypto.randomUUID();
      const authHash = hashAuthVerifier(authVerifier);
      const role = 'user';
      db.prepare(
        'INSERT INTO users (id, username, auth_hash, enc_salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      ).run(id, username, authHash, encSalt, role, Date.now());

      const token = createSession(id);
      sendJson(
        res,
        201,
        { user: { id, username, tag: null, role, encSalt } },
        { 'Set-Cookie': sessionCookie(token) }
      );
      return;
    }

    if (method === 'POST' && pathname === '/api/login') {
      const body = await readJsonBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const authVerifier = typeof body.authVerifier === 'string' ? body.authVerifier : '';

      if (!username || !authVerifier) {
        sendJson(res, 400, { error: 'Missing username or authVerifier' });
        return;
      }

      const user = db
        .prepare('SELECT id, username, tag, auth_hash, enc_salt, role FROM users WHERE username = ?')
        .get(username);
      if (!user || !verifyAuthVerifier(authVerifier, user.auth_hash)) {
        sendJson(res, 401, { error: 'Invalid credentials' });
        return;
      }

      const token = createSession(user.id);
      sendJson(
        res,
        200,
        {
          user: {
            id: user.id,
            username: user.username,
            tag: user.tag ?? null,
            role: user.role,
            encSalt: user.enc_salt,
          },
        },
        { 'Set-Cookie': sessionCookie(token) }
      );
      return;
    }

    if (method === 'POST' && pathname === '/api/logout') {
      const token = getSessionToken(req);
      if (token) {
        db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
      }
      sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
      return;
    }

    if (method === 'GET' && pathname === '/api/me') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      sendJson(res, 200, {
        user: {
          id: user.id,
          username: user.username,
          tag: user.tag,
          role: user.role,
          encSalt: user.encSalt,
        },
      });
      return;
    }

    if (method === 'PATCH' && pathname === '/api/profile/tag') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const body = await readJsonBody(req);
      const tag = normalizeTag(body.tag);
      if (!tag) {
        sendJson(res, 400, { error: 'Invalid tag. Use 3-24 lowercase letters, numbers, or underscores.' });
        return;
      }
      const existing = db
        .prepare('SELECT id FROM users WHERE tag = ? COLLATE NOCASE AND id != ?')
        .get(tag, user.id);
      if (existing) {
        sendJson(res, 409, { error: 'Tag is already taken' });
        return;
      }
      db.prepare('UPDATE users SET tag = ? WHERE id = ?').run(tag, user.id);
      sendJson(res, 200, {
        user: {
          id: user.id,
          username: user.username,
          tag,
          role: user.role,
          encSalt: user.encSalt,
        },
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/admin/users') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (user.role !== 'admin') {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }
      const users = db
        .prepare('SELECT id, username, tag, role, created_at AS createdAt FROM users ORDER BY created_at ASC')
        .all();
      sendJson(res, 200, { users });
      return;
    }

    if (method === 'GET' && pathname === '/api/admin/dashboard') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (user.role !== 'admin') {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }
      const now = Date.now();
      const rawUsers = db
        .prepare('SELECT id, username, tag, role, created_at AS createdAt FROM users ORDER BY created_at ASC')
        .all();
      const activeRows = db
        .prepare('SELECT DISTINCT user_id AS userId FROM sessions WHERE expires_at > ?')
        .all(now);
      const activeSet = new Set(activeRows.map((r) => r.userId));

      const memberships = db
        .prepare(
          `SELECT tm.user_id AS userId, t.id, t.name, tm.role
           FROM team_members tm
           JOIN teams t ON t.id = tm.team_id
           ORDER BY t.created_at ASC`
        )
        .all();
      const teamsByUser = new Map();
      for (const m of memberships) {
        if (!teamsByUser.has(m.userId)) teamsByUser.set(m.userId, []);
        teamsByUser.get(m.userId).push({ id: m.id, name: m.name, role: m.role });
      }

      const users = rawUsers.map((u) => ({
        id: u.id,
        username: u.username,
        tag: u.tag ?? null,
        role: u.role,
        active: activeSet.has(u.id),
        createdAt: u.createdAt,
        teams: teamsByUser.get(u.id) || [],
      }));

      const teams = db
        .prepare(
          `SELECT t.id, t.name, t.leader_id AS leaderId, COUNT(tm.user_id) AS memberCount
           FROM teams t
           LEFT JOIN team_members tm ON tm.team_id = t.id
           GROUP BY t.id
           ORDER BY t.created_at ASC`
        )
        .all();

      sendJson(res, 200, { users, teams });
      return;
    }

    if (method === 'POST' && pathname === '/api/admin/users') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (user.role !== 'admin') {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }

      const body = await readJsonBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const authVerifier = typeof body.authVerifier === 'string' ? body.authVerifier : '';
      const encSalt =
        typeof body.encSalt === 'string' && body.encSalt
          ? body.encSalt
          : crypto.randomBytes(16).toString('hex');
      const role = body.role === undefined ? 'user' : body.role;

      if (role === 'admin') {
        sendJson(res, 400, { error: 'Cannot create a second admin' });
        return;
      }

      if (!username || username.length > 64 || !authVerifier || (role !== 'user' && role !== 'team_leader')) {
        sendJson(res, 400, { error: 'Invalid username, authVerifier, or role' });
        return;
      }

      const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
      if (existing) {
        sendJson(res, 409, { error: 'Username already exists' });
        return;
      }

      const id = crypto.randomUUID();
      const authHash = hashAuthVerifier(authVerifier);
      db.prepare(
        'INSERT INTO users (id, username, auth_hash, enc_salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      ).run(id, username, authHash, encSalt, role, Date.now());

      sendJson(res, 201, { user: { id, username, tag: null, role, encSalt } });
      return;
    }

    if (method === 'PATCH' && pathname.startsWith('/api/admin/users/') && pathname.endsWith('/role')) {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (user.role !== 'admin') {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }

      const targetId = decodeURIComponent(
        pathname.slice('/api/admin/users/'.length, -'/role'.length)
      );
      if (!targetId || targetId.includes('/')) {
        sendJson(res, 400, { error: 'Invalid user ID' });
        return;
      }

      const body = await readJsonBody(req);
      const role = body.role;
      if (role !== 'team_leader' && role !== 'user') {
        sendJson(res, 400, { error: 'Role must be team_leader or user' });
        return;
      }

      const target = db
        .prepare('SELECT id, username, tag, role FROM users WHERE id = ?')
        .get(targetId);
      if (!target) {
        sendJson(res, 404, { error: 'User not found' });
        return;
      }
      if (target.role === 'admin') {
        sendJson(res, 400, { error: 'Cannot change admin role' });
        return;
      }

      db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, targetId);
      sendJson(res, 200, {
        user: { id: target.id, username: target.username, tag: target.tag ?? null, role },
      });
      return;
    }

    if (method === 'DELETE' && pathname.startsWith('/api/admin/users/')) {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (user.role !== 'admin') {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }

      const targetId = decodeURIComponent(pathname.slice('/api/admin/users/'.length));
      if (!targetId || targetId.includes('/')) {
        sendJson(res, 400, { error: 'Invalid user ID' });
        return;
      }
      if (targetId === user.id) {
        sendJson(res, 400, { error: 'Cannot delete yourself' });
        return;
      }

      const existing = db.prepare('SELECT id FROM users WHERE id = ?').get(targetId);
      if (!existing) {
        sendJson(res, 404, { error: 'User not found' });
        return;
      }

      db.prepare("UPDATE notes SET user_id = ? WHERE user_id = ? AND scope = 'team'").run(user.id, targetId);
      db.prepare("DELETE FROM notes WHERE user_id = ? AND scope = 'personal'").run(targetId);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(targetId);
      db.prepare('DELETE FROM users WHERE id = ?').run(targetId);

      sendJson(res, 200, { ok: true, id: targetId });
      return;
    }

    if (method === 'POST' && pathname === '/api/teams') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (user.role !== 'admin' && user.role !== 'team_leader') {
        sendJson(res, 403, { error: 'Only admins or team leaders can create teams' });
        return;
      }
      const body = await readJsonBody(req);
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      if (!name || name.length > 64) {
        sendJson(res, 400, { error: 'Invalid team name' });
        return;
      }
      const id = crypto.randomUUID();
      const now = Date.now();
      db.prepare('INSERT INTO teams (id, name, leader_id, created_at) VALUES (?, ?, ?, ?)').run(
        id,
        name,
        user.id,
        now
      );
      db.prepare('INSERT INTO team_members (team_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)').run(
        id,
        user.id,
        'leader',
        now
      );
      sendJson(res, 201, {
        team: {
          id,
          name,
          leaderId: user.id,
          role: 'leader',
          createdAt: now,
          members: [{ id: user.id, username: user.username, tag: user.tag, role: 'leader' }],
        },
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/teams') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const myTeams = db
        .prepare(
          `SELECT t.id, t.name, t.leader_id AS leaderId, tm.role, t.created_at AS createdAt
           FROM team_members tm
           JOIN teams t ON t.id = tm.team_id
           WHERE tm.user_id = ?
           ORDER BY t.created_at ASC`
        )
        .all(user.id);

      const membersStmt = db.prepare(
        `SELECT u.id, u.username, u.tag, tm.role
         FROM team_members tm
         JOIN users u ON u.id = tm.user_id
         WHERE tm.team_id = ?
         ORDER BY tm.joined_at ASC`
      );
      const teams = myTeams.map((t) => ({
        ...t,
        members: membersStmt.all(t.id).map((m) => ({
          id: m.id,
          username: m.username,
          tag: m.tag ?? null,
          role: m.role,
        })),
      }));
      sendJson(res, 200, { teams });
      return;
    }

    if (method === 'POST' && pathname.startsWith('/api/teams/') && pathname.endsWith('/invite')) {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const teamId = decodeURIComponent(
        pathname.slice('/api/teams/'.length, -'/invite'.length)
      );
      if (!teamId || teamId.includes('/')) {
        sendJson(res, 400, { error: 'Invalid team ID' });
        return;
      }
      const team = db.prepare('SELECT id, name, leader_id AS leaderId FROM teams WHERE id = ?').get(teamId);
      if (!team) {
        sendJson(res, 404, { error: 'Team not found' });
        return;
      }
      if (user.role !== 'admin' && team.leaderId !== user.id) {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }

      const body = await readJsonBody(req);
      const tag = normalizeTag(body.tag);
      if (!tag) {
        sendJson(res, 400, { error: 'Invalid tag' });
        return;
      }
      const target = db
        .prepare('SELECT id, username, tag FROM users WHERE tag = ? COLLATE NOCASE')
        .get(tag);
      if (!target) {
        sendJson(res, 404, { error: 'User with that tag not found' });
        return;
      }
      if (isTeamMember(teamId, target.id)) {
        sendJson(res, 409, { error: 'User is already a team member' });
        return;
      }
      const pending = db
        .prepare("SELECT id FROM team_invites WHERE team_id = ? AND to_user_id = ? AND status = 'pending'")
        .get(teamId, target.id);
      if (pending) {
        sendJson(res, 409, { error: 'Invite already pending' });
        return;
      }

      const inviteId = crypto.randomUUID();
      const now = Date.now();
      db.prepare(
        "INSERT INTO team_invites (id, team_id, from_user_id, to_user_id, status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)"
      ).run(inviteId, teamId, user.id, target.id, now);

      sendJson(res, 201, {
        invite: {
          id: inviteId,
          teamId,
          toUserId: target.id,
          toUsername: target.username,
          toTag: target.tag,
          status: 'pending',
          createdAt: now,
        },
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/notifications') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const notifications = db
        .prepare(
          `SELECT ti.id, ti.team_id AS teamId, t.name AS teamName,
                  u.username AS fromUsername, u.tag AS fromTag,
                  ti.status, ti.created_at AS createdAt
           FROM team_invites ti
           JOIN teams t ON t.id = ti.team_id
           JOIN users u ON u.id = ti.from_user_id
           WHERE ti.to_user_id = ? AND ti.status = 'pending'
           ORDER BY ti.created_at DESC`
        )
        .all(user.id)
        .map((n) => ({ ...n, fromTag: n.fromTag ?? null }));
      sendJson(res, 200, { notifications });
      return;
    }

    if (
      method === 'POST' &&
      pathname.startsWith('/api/notifications/') &&
      pathname.endsWith('/respond')
    ) {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const inviteId = decodeURIComponent(
        pathname.slice('/api/notifications/'.length, -'/respond'.length)
      );
      if (!inviteId || inviteId.includes('/')) {
        sendJson(res, 400, { error: 'Invalid notification ID' });
        return;
      }
      const body = await readJsonBody(req);
      const action = body.action;
      if (action !== 'accept' && action !== 'decline') {
        sendJson(res, 400, { error: 'Action must be accept or decline' });
        return;
      }
      const invite = db.prepare('SELECT * FROM team_invites WHERE id = ?').get(inviteId);
      if (!invite) {
        sendJson(res, 404, { error: 'Notification not found' });
        return;
      }
      if (invite.to_user_id !== user.id) {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
      }
      if (invite.status !== 'pending') {
        sendJson(res, 409, { error: 'Invite already responded to' });
        return;
      }

      const newStatus = action === 'accept' ? 'accepted' : 'declined';
      db.prepare('UPDATE team_invites SET status = ? WHERE id = ?').run(newStatus, inviteId);
      if (action === 'accept') {
        db.prepare(
          "INSERT OR IGNORE INTO team_members (team_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)"
        ).run(invite.team_id, user.id, Date.now());
      }
      sendJson(res, 200, { ok: true, status: newStatus, teamId: invite.team_id });
      return;
    }

    if (method === 'GET' && pathname === '/api/notes') {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }

      const scope = url.searchParams.get('scope');
      const teamId = url.searchParams.get('teamId');
      let rows;
      if (scope === 'personal') {
        rows = db
          .prepare('SELECT * FROM notes WHERE scope = ? AND user_id = ? ORDER BY updated_at DESC')
          .all('personal', user.id);
      } else if (scope === 'team') {
        if (teamId) {
          if (!isTeamMember(teamId, user.id)) {
            sendJson(res, 403, { error: 'Forbidden' });
            return;
          }
          rows = db
            .prepare("SELECT * FROM notes WHERE scope = 'team' AND team_id = ? ORDER BY updated_at DESC")
            .all(teamId);
        } else {
          rows = db
            .prepare(
              `SELECT * FROM notes
               WHERE scope = 'team' AND team_id IN (SELECT team_id FROM team_members WHERE user_id = ?)
               ORDER BY updated_at DESC`
            )
            .all(user.id);
        }
      } else {
        rows = db
          .prepare(
            `SELECT * FROM notes
             WHERE (scope = 'personal' AND user_id = ?)
                OR (scope = 'team' AND team_id IN (SELECT team_id FROM team_members WHERE user_id = ?))
             ORDER BY updated_at DESC`
          )
          .all(user.id, user.id);
      }

      sendJson(res, 200, { notes: rows.map(formatNote) });
      return;
    }

    if (pathname.startsWith('/api/notes/')) {
      const user = getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }

      const noteId = decodeURIComponent(pathname.slice('/api/notes/'.length));
      if (!noteId || noteId.includes('/')) {
        sendJson(res, 400, { error: 'Invalid note ID' });
        return;
      }

      if (method === 'PUT') {
        const body = await readJsonBody(req);
        const scope = body.scope;
        const teamId = typeof body.teamId === 'string' && body.teamId ? body.teamId : null;
        const ciphertext = body.ciphertext;
        const iv = body.iv;
        const salt = typeof body.salt === 'string' ? body.salt : '';
        const updatedAt = Number.isFinite(body.updatedAt) ? body.updatedAt : Date.now();

        if (
          (scope !== 'personal' && scope !== 'team') ||
          typeof ciphertext !== 'string' ||
          !ciphertext ||
          typeof iv !== 'string' ||
          !iv
        ) {
          sendJson(res, 400, { error: 'Invalid note payload' });
          return;
        }

        if (scope === 'team') {
          if (!teamId) {
            sendJson(res, 400, { error: 'teamId is required for team notes' });
            return;
          }
          if (!isTeamMember(teamId, user.id)) {
            sendJson(res, 403, { error: 'Forbidden' });
            return;
          }
        }

        const existing = db.prepare('SELECT * FROM notes WHERE id = ?').get(noteId);
        if (existing) {
          if (existing.scope === 'personal' && existing.user_id !== user.id) {
            sendJson(res, 403, { error: 'Forbidden' });
            return;
          }
          if (existing.scope === 'team' && !isTeamMember(existing.team_id, user.id)) {
            sendJson(res, 403, { error: 'Forbidden' });
            return;
          }
          if (Number.isInteger(body.version) && body.version < existing.version) {
            sendJson(res, 409, { error: 'Version conflict', note: formatNote(existing) });
            return;
          }
          const nextVersion = existing.version + 1;
          db.prepare(
            'UPDATE notes SET scope = ?, team_id = ?, ciphertext = ?, iv = ?, salt = ?, version = ?, updated_at = ? WHERE id = ?'
          ).run(scope, scope === 'team' ? teamId : null, ciphertext, iv, salt, nextVersion, updatedAt, noteId);
        } else {
          const version = Number.isInteger(body.version) && body.version > 0 ? body.version : 1;
          db.prepare(
            'INSERT INTO notes (id, user_id, scope, team_id, ciphertext, iv, salt, version, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
          ).run(noteId, user.id, scope, scope === 'team' ? teamId : null, ciphertext, iv, salt, version, updatedAt);
        }

        const saved = db.prepare('SELECT * FROM notes WHERE id = ?').get(noteId);
        sendJson(res, 200, { note: formatNote(saved) });
        return;
      }

      if (method === 'DELETE') {
        const existing = db.prepare('SELECT * FROM notes WHERE id = ?').get(noteId);
        if (existing) {
          if (existing.scope === 'personal' && existing.user_id !== user.id) {
            sendJson(res, 403, { error: 'Forbidden' });
            return;
          }
          if (existing.scope === 'team' && !isTeamMember(existing.team_id, user.id)) {
            sendJson(res, 403, { error: 'Forbidden' });
            return;
          }
          db.prepare('DELETE FROM notes WHERE id = ?').run(noteId);
        }
        sendJson(res, 200, { ok: true, id: noteId });
        return;
      }
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    const status = err.message === 'Payload too large' ? 413 : err.message === 'Invalid JSON' ? 400 : 500;
    sendJson(res, status, { error: err.message || 'Internal server error' });
  }
});

function deriveEnvAuthVerifier(username, password) {
  const authSalt = crypto
    .createHash('sha256')
    .update(`np-auth-v1|${username}`)
    .digest()
    .subarray(0, 16);
  const master = crypto.pbkdf2Sync(password, authSalt, 600000, 32, 'sha256');
  const bits = crypto.hkdfSync('sha256', master, Buffer.alloc(32), Buffer.from('np-auth-key'), 32);
  return Buffer.from(bits).toString('base64');
}

function ensureEnvAdmin() {
  const adminUser = typeof process.env.ADMIN_USER === 'string' ? process.env.ADMIN_USER.trim() : '';
  const adminPass = typeof process.env.ADMIN_PASS === 'string' ? process.env.ADMIN_PASS : '';
  if (!adminUser || adminUser.length > 64 || adminPass.length < 8) {
    return;
  }

  const authVerifier = deriveEnvAuthVerifier(adminUser, adminPass);
  const authHash = hashAuthVerifier(authVerifier);

  db.prepare("UPDATE users SET role = 'user' WHERE role = 'admin' AND username != ?").run(adminUser);

  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(adminUser);
  if (existing) {
    db.prepare("UPDATE users SET auth_hash = ?, role = 'admin' WHERE id = ?").run(authHash, existing.id);
    return;
  }

  const id = crypto.randomUUID();
  const encSalt = crypto.randomBytes(16).toString('base64');
  db.prepare(
    "INSERT INTO users (id, username, auth_hash, enc_salt, role, created_at) VALUES (?, ?, ?, ?, 'admin', ?)"
  ).run(id, adminUser, authHash, encSalt, Date.now());
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  ensureEnvAdmin();
  server.listen(PORT, HOST, () => {
    console.log(`Local Notepad Sync server listening on http://${HOST}:${PORT}`);
  });
}

export default server;
