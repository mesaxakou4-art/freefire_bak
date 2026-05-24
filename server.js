
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fetch = (...args) => import('node-fetch').then(({default: f}) => f(...args));
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'ff_real_2026_secure';

app.use(cors({origin: '*'}));
app.use(express.json({limit: '20mb'}));
app.use(express.urlencoded({extended: true, limit: '20mb'}));

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
app.use('/uploads', express.static(uploadDir));

const db = new sqlite3.Database('./ff_universe_real.db');
const GARENA_API = 'https://freefire-api-six.vercel.app/get_player_personal_show';

// INIT TABLES
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    uid_ff TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    pseudo TEXT NOT NULL,
    niveau INTEGER,
    signature TEXT,
    avatar_id TEXT,
    likes INTEGER DEFAULT 0,
    rank_br INTEGER,
    rank_cs INTEGER,
    verified INTEGER DEFAULT 0,
    password_hash TEXT,
    photo_url TEXT,
    bio TEXT,
    points_ffu INTEGER DEFAULT 1000,
    last_sync DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_uid TEXT NOT NULL,
    to_uid TEXT NOT NULL,
    message TEXT,
    status TEXT DEFAULT 'pending',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(from_uid, to_uid),
    FOREIGN KEY(from_uid) REFERENCES users(uid_ff),
    FOREIGN KEY(to_uid) REFERENCES users(uid_ff)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS friends (
    user_uid TEXT NOT NULL,
    friend_uid TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(user_uid, friend_uid),
    FOREIGN KEY(user_uid) REFERENCES users(uid_ff),
    FOREIGN KEY(friend_uid) REFERENCES users(uid_ff)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    leader_uid TEXT NOT NULL,
    game_mode TEXT DEFAULT 'BR',
    logo_url TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(leader_uid) REFERENCES users(uid_ff)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS group_members (
    group_id INTEGER NOT NULL,
    uid_ff TEXT NOT NULL,
    role TEXT DEFAULT 'member',
    joined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(group_id, uid_ff),
    FOREIGN KEY(group_id) REFERENCES groups(id),
    FOREIGN KEY(uid_ff) REFERENCES users(uid_ff)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS forum_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid_ff TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    category TEXT DEFAULT 'general',
    background_url TEXT,
    likes INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(uid_ff) REFERENCES users(uid_ff)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid_ff TEXT NOT NULL,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT,
    link TEXT,
    from_uid TEXT,
    read INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(uid_ff) REFERENCES users(uid_ff)
  )`);
});

const auth = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if(!token) return res.status(401).json({error: 'Token requis'});
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({error: 'Token invalide'}); }
};

// 1. VÉRIFICATION GARENA RÉELLE
app.get('/api/verify/:region/:uid', async (req, res) => {
  const {region, uid} = req.params;
  try {
    const r = await fetch(`${GARENA_API}?server=${region}&uid=${uid}`);
    const data = await r.json();
    
    if(!data?.AccountInfo?.AccountName) {
      return res.status(404).json({success: false, error: 'UID introuvable sur Garena'});
    }
    
    const info = data.AccountInfo;
    const profile = {
      uid_ff: uid,
      region: region.toUpperCase(),
      pseudo: info.AccountName,
      niveau: info.AccountLevel,
      signature: info.AccountSignature || '',
      avatar_id: info.AccountAvatarId,
      likes: info.AccountLikes || 0,
      rank_br: data.BasicInfo?.Rank || 0,
      rank_cs: data.BasicInfo?.CsRank || 0,
      verified: 1
    };
    
    db.run(`INSERT OR REPLACE INTO users 
      (uid_ff, region, pseudo, niveau, signature, avatar_id, likes, rank_br, rank_cs, verified, last_sync)
      VALUES (?,?,?,?,?,?,?,?,?,?,datetime('now'))`,
      [profile.uid_ff, profile.region, profile.pseudo, profile.niveau, profile.signature, 
       profile.avatar_id, profile.likes, profile.rank_br, profile.rank_cs, 1]);
    
    res.json({success: true, source: 'GARNA_OFFICIAL', profile});
  } catch(e) {
    res.status(500).json({success: false, error: 'Erreur API Garena', details: e.message});
  }
});

// 2. REGISTER (uniquement après vérification)
app.post('/api/register', async (req, res) => {
  const {uid_ff, password, bio} = req.body;
  db.get('SELECT * FROM users WHERE uid_ff=? AND verified=1', [uid_ff], async (err, user) => {
    if(!user) return res.status(400).json({error: 'UID non vérifié. Utilisez /api/verify d'abord'});
    if(user.password_hash) return res.status(400).json({error: 'Compte déjà créé'});
    
    const hash = await bcrypt.hash(password, 10);
    db.run('UPDATE users SET password_hash=?, bio=COALESCE(?,bio) WHERE uid_ff=?', [hash, bio, uid_ff], () => {
      const token = jwt.sign({uid_ff: user.uid_ff, pseudo: user.pseudo}, JWT_SECRET);
      res.json({success: true, token, user});
    });
  });
});

// 3. LOGIN
app.post('/api/login', (req, res) => {
  const {uid_ff, password} = req.body;
  db.get('SELECT * FROM users WHERE uid_ff=?', [uid_ff], async (e, u) => {
    if(!u?.password_hash) return res.status(404).json({error: 'Compte non trouvé'});
    const ok = await bcrypt.compare(password, u.password_hash);
    if(!ok) return res.status(401).json({error: 'Mot de passe incorrect'});
    const token = jwt.sign({uid_ff: u.uid_ff}, JWT_SECRET);
    delete u.password_hash;
    res.json({success: true, token, user: u});
  });
});

// 4. SYNC 24H
app.post('/api/sync/:uid', async (req, res) => {
  db.get('SELECT region FROM users WHERE uid_ff=?', [req.params.uid], async (e, u) => {
    if(!u) return res.status(404).json({error: 'Utilisateur non vérifié'});
    try {
      const r = await fetch(`${GARENA_API}?server=${u.region.toLowerCase()}&uid=${req.params.uid}`);
      const data = await r.json();
      if(data.AccountInfo) {
        db.run(`UPDATE users SET pseudo=?, niveau=?, signature=?, likes=?, rank_br=?, rank_cs=?, last_sync=datetime('now') WHERE uid_ff=?`,
          [data.AccountInfo.AccountName, data.AccountInfo.AccountLevel, data.AccountInfo.AccountSignature,
           data.AccountInfo.AccountLikes, data.BasicInfo?.Rank, data.BasicInfo?.CsRank, req.params.uid]);
        res.json({success: true, synced: true});
      } else res.status(404).json({error: 'Sync impossible'});
    } catch(err) { res.status(500).json({error: err.message}); }
  });
});

// Sync tous les utilisateurs (à appeler via cron toutes les 24h)
app.post('/api/sync-all', async (req, res) => {
  db.all('SELECT uid_ff, region FROM users WHERE verified=1', [], async (e, users) => {
    let count = 0;
    for(const u of users || []) {
      try {
        await fetch(`${req.protocol}://${req.get('host')}/api/sync/${u.uid_ff}`, {method: 'POST'});
        count++;
        await new Promise(r => setTimeout(r, 500)); // évite rate limit
      } catch {}
    }
    res.json({success: true, synced: count});
  });
});

// 5. UPLOAD PHOTO RÉEL
app.post('/api/upload-photo', auth, (req, res) => {
  const {uid_ff, imageBase64} = req.body;
  const m = imageBase64?.match(/^data:image\/(png|jpe?g|webp);base64,(.+)$/);
  if(!m) return res.status(400).json({error: 'Image invalide'});
  const filename = `${uid_ff}_${Date.now()}.${m[1]}`;
  fs.writeFileSync(path.join(uploadDir, filename), Buffer.from(m[2], 'base64'));
  const url = `/uploads/${filename}`;
  db.run('UPDATE users SET photo_url=? WHERE uid_ff=?', [url, uid_ff]);
  res.json({success: true, url: `${req.protocol}://${req.get('host')}${url}`});
});

// 6. INVITATIONS (réelles)
app.post('/api/invite', auth, (req, res) => {
  const {from_uid, to_uid, message} = req.body;
  db.run('INSERT INTO invitations (from_uid, to_uid, message) VALUES (?,?,?)', [from_uid, to_uid, message||''], function(err) {
    if(err) return res.status(400).json({error: 'Invitation déjà envoyée'});
    db.get('SELECT pseudo FROM users WHERE uid_ff=?', [from_uid], (e, u) => {
      db.run('INSERT INTO notifications (uid_ff, type, title, message, link, from_uid) VALUES (?,?,?,?,?,?)',
        [to_uid, 'friend_request', 'Demande d'ami', `${u.pseudo} veut être ton ami`, `/profile/${from_uid}`, from_uid]);
    });
    res.json({success: true, id: this.lastID});
  });
});

app.get('/api/invitations/:uid', (req, res) => {
  db.all(`SELECT i.*, u.pseudo, u.niveau, u.photo_url FROM invitations i 
          JOIN users u ON i.from_uid = u.uid_ff 
          WHERE i.to_uid=? AND i.status='pending' ORDER BY i.created_at DESC`,
    [req.params.uid], (e, rows) => res.json({success: true, invitations: rows}));
});

app.post('/api/invite/accept', auth, (req, res) => {
  const {invitation_id} = req.body;
  db.get('SELECT * FROM invitations WHERE id=?', [invitation_id], (e, inv) => {
    if(!inv) return res.status(404).json({error: 'Introuvable'});
    db.run('UPDATE invitations SET status="accepted" WHERE id=?', [invitation_id]);
    db.run('INSERT OR IGNORE INTO friends VALUES (?, ?, datetime("now"))', [inv.from_uid, inv.to_uid]);
    db.run('INSERT OR IGNORE INTO friends VALUES (?, ?, datetime("now"))', [inv.to_uid, inv.from_uid]);
    const garenaLink = `https://ff.garena.com/profile/${inv.to_uid}`;
    db.run('INSERT INTO notifications (uid_ff, type, title, message, link, from_uid) VALUES (?,?,?,?,?,?)',
      [inv.from_uid, 'friend_accepted', 'Ami ajouté', 'Voir son profil Garena', garenaLink, inv.to_uid]);
    res.json({success: true, garena_url: garenaLink});
  });
});

app.post('/api/invite/decline', auth, (req, res) => {
  db.run('UPDATE invitations SET status="declined" WHERE id=?', [req.body.invitation_id], () => res.json({success: true}));
});

// 7. AMIS
app.get('/api/friends/:uid', (req, res) => {
  db.all(`SELECT u.uid_ff, u.pseudo, u.niveau, u.region, u.photo_url, u.verified 
          FROM friends f JOIN users u ON f.friend_uid = u.uid_ff WHERE f.user_uid=?`,
    [req.params.uid], (e, rows) => res.json({success: true, friends: rows}));
});

// 8. GROUPES
app.post('/api/group/create', auth, (req, res) => {
  const {name, description, leader_uid, game_mode} = req.body;
  db.run('INSERT INTO groups (name, description, leader_uid, game_mode) VALUES (?,?,?,?)',
    [name, description, leader_uid, game_mode], function() {
      db.run('INSERT INTO group_members VALUES (?,?,?,datetime("now"))', [this.lastID, leader_uid, 'leader']);
      res.json({success: true, group_id: this.lastID});
    });
});

app.get('/api/groups', (req, res) => {
  db.all(`SELECT g.*, u.pseudo as leader_name, COUNT(m.uid_ff) as members 
          FROM groups g LEFT JOIN users u ON g.leader_uid=u.uid_ff 
          LEFT JOIN group_members m ON g.id=m.group_id GROUP BY g.id`,
    [], (e, rows) => res.json({success: true, groups: rows}));
});

app.post('/api/group/add', auth, (req, res) => {
  db.run('INSERT OR IGNORE INTO group_members VALUES (?,?,?,datetime("now"))',
    [req.body.group_id, req.body.uid_ff, 'member'], function() {
      if(this.changes===0) return res.status(400).json({error: 'Déjà membre'});
      res.json({success: true});
    });
});

// 9. FORUM
app.post('/api/forum/post', auth, (req, res) => {
  const {uid_ff, title, content, category, background_url} = req.body;
  db.run('INSERT INTO forum_posts (uid_ff, title, content, category, background_url) VALUES (?,?,?,?,?)',
    [uid_ff, title, content, category, background_url], function() {
      res.json({success: true, post_id: this.lastID});
    });
});

app.get('/api/forum', (req, res) => {
  db.all(`SELECT f.*, u.pseudo, u.photo_url FROM forum_posts f JOIN users u ON f.uid_ff=u.uid_ff ORDER BY f.created_at DESC LIMIT 100`,
    [], (e, rows) => res.json({success: true, posts: rows}));
});

// 10. NOTIFICATIONS
app.get('/api/notifications/:uid', (req, res) => {
  db.all('SELECT * FROM notifications WHERE uid_ff=? ORDER BY created_at DESC LIMIT 30', [req.params.uid],
    (e, rows) => res.json({success: true, notifications: rows}));
});

// 11. LEADERBOARD (vrais joueurs vérifiés)
app.get('/api/leaderboard', (req, res) => {
  db.all('SELECT uid_ff, pseudo, niveau, region, photo_url, likes, rank_br FROM users WHERE verified=1 ORDER BY niveau DESC, likes DESC LIMIT 100',
    [], (e, rows) => res.json({success: true, leaderboard: rows}));
});

// 12. PROFILE
app.get('/api/profile/:uid', (req, res) => {
  db.get('SELECT uid_ff, pseudo, niveau, region, signature, photo_url, bio, likes, rank_br, rank_cs, verified, last_sync FROM users WHERE uid_ff=?',
    [req.params.uid], (e, u) => {
      if(!u) return res.status(404).json({error: 'Non trouvé'});
      res.json({success: true, profile: u});
    });
});

app.get('/', (req, res) => res.json({status: 'FF Universe REAL - All functions, No simulations', version: '4.0'}));

app.listen(PORT, () => console.log('REAL backend running'));
