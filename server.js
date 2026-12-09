const http = require("http");
const { WebSocketServer } = require("ws");
const sqlite3 = require("sqlite3").verbose();
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");

// ============================================================
// CONFIGURATION
// ============================================================

// Railway Volume should be mounted at:
//
// /data
//
// Optional environment override:
//
// DB_DIR=/data
//
// Persistent SQLite database:
//
// /data/users.db
//
// Persistent backups:
//
// /data/backups/

const DB_DIR = process.env.DB_DIR || "/data";

// ============================================================
// PERSISTENT STORAGE DIRECTORY
// ============================================================

// Make sure the Railway Volume directory exists.

if (!fs.existsSync(DB_DIR)) {
    fs.mkdirSync(
        DB_DIR,
        { recursive: true }
    );
}

// ============================================================
// BACKUP DIRECTORY
// ============================================================

const BACKUP_DIR = path.join(DB_DIR, "backups");

if (!fs.existsSync(BACKUP_DIR)) {
    fs.mkdirSync(
        BACKUP_DIR,
        { recursive: true }
    );
}

// ============================================================
// STORAGE PATHS
// ============================================================

const DB_PATH = path.join(DB_DIR, "users.db");

console.log("==========================================");
console.log("Persistent storage configuration");
console.log("DB_DIR:", DB_DIR);
console.log("DB_PATH:", DB_PATH);
console.log("BACKUP_DIR:", BACKUP_DIR);
console.log("==========================================");

// ============================================================
// HELPERS
// ============================================================

function makeSecret() {
    return crypto
        .randomBytes(32)
        .toString("hex");
}

function sign(data, secret) {
    return crypto
        .createHmac("sha256", secret)
        .update(data)
        .digest("base64");
}

function sha(s) {
    return crypto
        .createHash("sha256")
        .update(s)
        .digest("hex");
}

// ============================================================
// SERVER-AUTHORITATIVE USERNAME VALIDATION
// ============================================================

const USERNAME_MIN_LENGTH = 3;
const USERNAME_MAX_LENGTH = 20;

// Extend these lists through the hosting environment. They are a moderation
// filter, not a complete hate-speech or impersonation detector.
const DEFAULT_RESTRICTED_USERNAME_TERMS = [
    "admin", "administrator", "support", "root", "moderator", "mod",
    "staff", "system"
];
const DEFAULT_PROTECTED_IDENTITY_TERMS = [
    "staff", "discord", "steam", "playstation", "xbox",
    "roblox", "minecraft", "fortnite", "openai"
];

// EDIT THIS ARRAY to add terms that must not appear in a username.
// These are example profanity terms; replace/add entries to match your game's
// moderation policy. Keep each term in quotes and separate entries with commas.
const DEFAULT_PROHIBITED_USERNAME_TERMS = [
 "fuck",
"cunt",
"nigger",
"spic",
"gook",
"kike"
];

function readUsernameTermList(envName, defaults = []) {
    const configured = String(process.env[envName] || "")
        .split(",")
        .map(term => term.trim())
        .filter(Boolean);
    return [...new Set([...defaults, ...configured].map(term => term.toLocaleLowerCase()))];
}

const RESTRICTED_USERNAME_TERMS = readUsernameTermList(
    "USERNAME_RESTRICTED_TERMS",
    DEFAULT_RESTRICTED_USERNAME_TERMS
);
const PROTECTED_IDENTITY_TERMS = readUsernameTermList(
    "USERNAME_PROTECTED_TERMS",
    DEFAULT_PROTECTED_IDENTITY_TERMS
);

const PROHIBITED_USERNAME_TERMS = readUsernameTermList(
    "USERNAME_PROHIBITED_TERMS",
    DEFAULT_PROHIBITED_USERNAME_TERMS
);

function compactUsername(value) {
    return String(value || "")
        .normalize("NFKC")
        .toLocaleLowerCase()
        .replace(/[\p{P}\p{S}\p{Z}\p{C}_-]+/gu, "");
}

function usernameContainsTerm(compact, term) {
    const normalizedTerm = compactUsername(term);
    return normalizedTerm.length > 0 && compact.includes(normalizedTerm);
}

function validateRegistrationUsername(rawUsername) {
    const username = String(rawUsername || "").trim();
    const length = [...username].length;

    if (!username) {
        return { ok: false, message: "Please enter a username." };
    }
    if (length < USERNAME_MIN_LENGTH) {
        return { ok: false, message: `Username must be at least ${USERNAME_MIN_LENGTH} characters long.` };
    }
    if (length > USERNAME_MAX_LENGTH) {
        return { ok: false, message: `Username must be no more than ${USERNAME_MAX_LENGTH} characters long.` };
    }
    if (/[\p{C}]/u.test(username)) {
        return { ok: false, message: "Username contains unsupported characters. Please choose another username." };
    }

    const compact = compactUsername(username);
    if (RESTRICTED_USERNAME_TERMS.some(term => usernameContainsTerm(compact, term))) {
        return { ok: false, message: "That username contains a restricted system keyword. Please choose another username." };
    }
    if (PROHIBITED_USERNAME_TERMS.some(term => usernameContainsTerm(compact, term))) {
        return { ok: false, message: "That username may violate our community guidelines. Please choose another username." };
    }

 if (PROHIBITED_USERNAME_TERMS.some(
    term => usernameContainsTerm(compact, term)
)) {
    return {
        ok: false,
        message: "That username may violate our community guidelines. Please choose another username."
    };
}
    if (PROTECTED_IDENTITY_TERMS.some(term => usernameContainsTerm(compact, term))) {
        return { ok: false, message: "That username may impersonate a brand, public figure, or official staff member. Please choose another username." };
    }

    return { ok: true, username };
}

function sendRegistrationFailure(ws, message) {
    if (ws.readyState === 1) {
        ws.send(JSON.stringify({
            type: "REGISTER_RESP",
            success: false,
            message
        }));
    }
}

// ============================================================
// SQLITE
// ============================================================

const db = new sqlite3.Database(
    DB_PATH,
    (err) => {
        if (err) {
            console.error("❌ SQLite database failed to open:");
            console.error(err);
            process.exit(1);
        }

        console.log("✅ SQLite database opened:");
        console.log(DB_PATH);
    }
);

// ============================================================
// SQLITE PERFORMANCE / SAFETY
// ============================================================

db.serialize(() => {
    // WAL allows SQLite to handle reads
    // while writes are occurring.
    db.run(
        "PRAGMA journal_mode = WAL",
        err => {
            if (err) {
                console.error("❌ SQLite WAL mode error:", err.message);
            } else {
                console.log("✅ SQLite WAL mode enabled");
            }
        }
    );

    // Good balance between durability
    // and performance for this server.
    db.run(
        "PRAGMA synchronous = NORMAL",
        err => {
            if (err) {
                console.error("❌ SQLite synchronous setting error:", err.message);
            }
        }
    );

    // Prevent immediate SQLITE_BUSY failures
    // when multiple operations briefly overlap.
    db.run(
        "PRAGMA busy_timeout = 5000",
        err => {
            if (err) {
                console.error("❌ SQLite busy timeout error:", err.message);
            }
        }
    );
});
// ============================================================
// DATABASE TABLES
// ============================================================

db.serialize(() => {

    // ================= USERS =================

    db.run(`
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT,
            secret TEXT,
            cheat_flags INTEGER DEFAULT 0,
            last_stats_hash TEXT,
            device TEXT
        )
    `);

    db.run("ALTER TABLE users ADD COLUMN tier INTEGER NOT NULL DEFAULT 1 CHECK(tier BETWEEN 1 AND 7)", err => {
        if (err && !/duplicate column name/i.test(err.message)) console.error("[TIER DB]", err.message);
    });

    db.run(`
        CREATE TABLE IF NOT EXISTS login_rate_limits (
            rate_key TEXT PRIMARY KEY,
            window_started_at INTEGER NOT NULL,
            hit_count INTEGER NOT NULL
        )
    `);

    // Case-insensitive uniqueness prevents duplicate accounts such as Player
    // and player, including when two registration requests arrive together.
    db.run(
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase
         ON users(username COLLATE NOCASE)`,
        err => {
            if (err) {
                console.error(
                    "[USERNAME SECURITY] Could not create case-insensitive username index. " +
                    "Check for existing accounts whose usernames differ only by case:",
                    err.message
                );
            }
        }
    );

    // ================= PLAYER STATS =================

    db.run(`
        CREATE TABLE IF NOT EXISTS player_stats (
            username TEXT PRIMARY KEY,
            json TEXT
        )
    `);

    // ================= HWID BANS =================

    db.run(`
        CREATE TABLE IF NOT EXISTS hwid_bans (
            hwid TEXT PRIMARY KEY,
            reason TEXT,
            created_at INTEGER
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS trusted_devices (
            username TEXT NOT NULL,
            device_id TEXT NOT NULL,
            public_key TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY(username, device_id)
        )
    `);


});
// ============================================================
// HWID
// ============================================================

function banHWID(hwid, reason) {
    if (!hwid) {
        return;
    }

    db.run(
        `
        INSERT OR IGNORE INTO hwid_bans
        VALUES(?,?,?)
        `,
        [hwid, reason, Date.now()],
        err => {
            if (err) {
                console.error("❌ Failed to ban HWID:", err.message);
            }
        }
    );
}

function isHWIDBanned(hwid, cb) {
    if (!hwid) {
        cb(null);
        return;
    }

    db.get(
        `
        SELECT reason
        FROM hwid_bans
        WHERE hwid=?
        `,
        [hwid],
        (e, row) => {
            cb(row ? row.reason : null);
        }
    );
}
// ============================================================
// CHEAT DETECTION
// ============================================================

function isImpossible(oldS, newS) {
    if (!oldS || !oldS.kills) {
        return false;
    }

    if (
        (newS.kills || 0) -
        (oldS.kills || 0) > 50
    ) {
        return true;
    }

    if (
        (newS.bossKills || 0) -
        (oldS.bossKills || 0) > 3
    ) {
        return true;
    }

    if (
        (newS.xp || 0) -
        (oldS.xp || 0) > 10000
    ) {
        return true;
    }

    if (
        (newS.timeSurvived || 0) -
        (oldS.timeSurvived || 0) > 3600
    ) {
        return true;
    }

    return false;
}

function flag(username, reason) {
    // Signature mismatch diagnostics are intentionally silent. Authentication
    // is bound to the logged-in WebSocket session rather than a generic HMAC
    // shared by unrelated message payloads.
    if (reason === "BAD_SIGNATURE") return;

    console.warn("[SECURITY]", username, reason);

    // Only confirmed impossible-progress detections affect cheat flags
    // or trigger the existing HWID-ban rule.
    if (reason !== "IMPOSSIBLE_PROGRESS") {
        console.warn(
            "[SECURITY] No automatic penalty for:", reason
        );
        return;
    }

    db.get(
        "SELECT device FROM users WHERE username = ?",
        [username],
        (err, row) => {
            if (err) {
                console.error(
                    "[SECURITY] Could not read account device:",
                    err.message
                );
                return;
            }

            if (row && row.device) {
                banHWID(row.device, "Cheating");
            }
        }
    );

    db.run(
        `UPDATE users
         SET cheat_flags = COALESCE(cheat_flags, 0) + 1
         WHERE username = ?`,
        [username],
        err => {
            if (err) {
                console.error(
                    "[SECURITY] Could not update cheat flags:",
                    err.message
                );
            }
        }
    );
}

// ============================================================
// TRUSTED DEVICE REGISTRATION
// ============================================================

const TIER_REQUIREMENTS = [[1,100,5],[3,300,10],[5,700,20],[8,1500,35],[12,3000,60],[18,6000,90],[25,10000,150]];

function base64Url(value) {
    return Buffer.from(value, "base64")
        .toString("base64")
        .replace(/=/g, "")
        .replace(/\+/g, "-")
        .replace(/\//g, "_");
}

function rsaXmlToPublicKey(xml) {
    const readTag = name => {
        const match = String(xml || "").match(
            new RegExp(`<${name}>([^<]+)</${name}>`)
        );

        return match ? match[1] : null;
    };

    const modulus = readTag("Modulus");
    const exponent = readTag("Exponent");

    if (!modulus || !exponent) {
        throw new Error("Invalid RSA XML public key.");
    }

    return crypto.createPublicKey({
        key: {
            kty: "RSA",
            n: base64Url(modulus),
            e: base64Url(exponent)
        },
        format: "jwk"
    });
}

function handleDeviceRegistration(ws, data) {
    const username = String(data.username || "").trim();
    const secret = String(data.secret || "");
    const deviceId = String(data.deviceId || "").trim();
    const publicKeyXml = String(data.publicKey || "");
    const timestamp = Number(data.timestamp);
    const signature = String(data.signature || "");

    const respond = (success, message, deviceToken = null) => {
        if (ws.readyState === 1) {
            ws.send(JSON.stringify({
                type: "DEVICE_REGISTER_RESP",
                success,
                message,
                deviceToken
            }));
        }
    };

    if (
        !username ||
        !secret ||
        !deviceId ||
        !publicKeyXml ||
        !Number.isFinite(timestamp) ||
        !signature
    ) {
        respond(false, "Device registration request is incomplete.");
        return;
    }

    // Reject stale or future-dated signed requests (5-minute window).
    const nowSeconds = Math.floor(Date.now() / 1000);

    if (Math.abs(nowSeconds - timestamp) > 300) {
        respond(
            false,
            "Device registration request expired. Please try again."
        );
        return;
    }

    db.get(
        "SELECT secret FROM users WHERE username = ?",
        [username],
        (lookupErr, user) => {
            if (lookupErr || !user || user.secret !== secret) {
                respond(
                    false,
                    "Authentication failed. Please log in again."
                );
                return;
            }

            try {
                const signingData = `${username}|${deviceId}|${timestamp}`;
                const publicKey = rsaXmlToPublicKey(publicKeyXml);
                const signatureBytes = Buffer.from(signature, "base64");

                const valid = crypto.verify(
                    "sha256",
                    Buffer.from(signingData, "utf8"),
                    publicKey,
                    signatureBytes
                );

                if (!valid) {
                    console.warn(
                        "[DEVICE REGISTER] Invalid device proof for account:",
                        username
                    );

                    respond(
                        false,
                        "Device proof could not be verified. Please retry."
                    );
                    return;
                }

                const deviceToken = crypto.randomBytes(32).toString("hex");
                const tokenHash = sha(deviceToken);

                db.run(
                    `INSERT INTO trusted_devices
                        (username, device_id, public_key, token_hash, created_at)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT(username, device_id) DO UPDATE SET
                        public_key = excluded.public_key,
                        token_hash = excluded.token_hash,
                        created_at = excluded.created_at`,
                    [
                        username,
                        deviceId,
                        publicKeyXml,
                        tokenHash,
                        Date.now()
                    ],
                    saveErr => {
                        if (saveErr) {
                            console.error(
                                "[DEVICE REGISTER] Database write failed:",
                                saveErr.message
                            );

                            respond(
                                false,
                                "Could not save trusted device. Please try again."
                            );
                            return;
                        }

                        console.log(
                            "[DEVICE REGISTER] Trusted device saved for",
                            username
                        );

                        respond(
                            true,
                            "Device trusted successfully.",
                            deviceToken
                        );
                    }
                );
            } catch (err) {
                console.error(
                    "[DEVICE REGISTER] Verification error:",
                    err.message
                );

                respond(
                    false,
                    "Device registration could not be verified."
                );
            }
        }
    );
}
// ============================================================
// HTTP SERVER
// ============================================================

const ADMIN_RESET_TOKEN = process.env.ADMIN_RESET_TOKEN || "";

function runDatabaseStatement(sql) {
    return new Promise((resolve, reject) => {
        db.run(sql, err => err ? reject(err) : resolve());
    });
}

async function deletePlayerAccountAndData(usernameInput) {
    const requestedUsername = String(usernameInput || "").trim();
    if (!requestedUsername || requestedUsername.length > 20) {
        throw new Error("A valid username is required.");
    }

    // Resolve the exact stored username, but allow the admin to enter any case.
    const account = await dbGetAsync(
        "SELECT username FROM users WHERE username = ? COLLATE NOCASE LIMIT 1",
        [requestedUsername]
    );

    if (!account) {
        return { deleted: false, username: requestedUsername };
    }

    const username = account.username;
    const usernameLower = username.toLocaleLowerCase();

    // Capture the account's stored device before deleting its user row.
    const accountRow = await dbGetAsync(
        "SELECT device FROM users WHERE username = ?",
        [username]
    );

    // Delete retained account data.
    const statements = [
        ["DELETE FROM player_stats WHERE username = ?", [username]],
        ["DELETE FROM trusted_devices WHERE username = ?", [username]],
        ["DELETE FROM login_rate_limits WHERE rate_key = ?", [sha(`login-account:${usernameLower}`)]],
        ["DELETE FROM users WHERE username = ?", [username]]
    ];

    await runDatabaseStatement("BEGIN IMMEDIATE TRANSACTION");
    try {
        for (const [sql, params] of statements) {
            await dbRunAsync(sql, params);
        }
        await runDatabaseStatement("COMMIT");
    } catch (err) {
        try { await runDatabaseStatement("ROLLBACK"); } catch {}
        throw err;
    }

    // Remove the player's individual JSON stat backup, if one exists.
    // Usernames are validated at registration; basename check adds a second
    // safeguard so a crafted input can never address a file outside BACKUP_DIR.
    const backupName = `${username}.json`;
    if (path.basename(backupName) === backupName) {
        const backupPath = path.join(BACKUP_DIR, backupName);
        try {
            if (fs.existsSync(backupPath) && fs.statSync(backupPath).isFile()) {
                fs.unlinkSync(backupPath);
            }
        } catch (err) {
            console.error(`[ADMIN DELETE] Could not remove stat backup for ${username}:`, err.message);
            throw new Error("The database account was deleted, but its stat backup could not be removed. Check the server logs.");
        }
    }

    // Close every live session for the deleted account so it cannot continue
    // playing or recreate account data using an already-authenticated socket.
    if (typeof wss !== "undefined") {
        wss.clients.forEach(client => {
            if (String(client.username || "").toLocaleLowerCase() === usernameLower) {
                try { client.close(4001, "Your account was deleted by the server administrator."); } catch {}
            }
        });
    }

    // Do not remove a matching HWID ban: those are device-wide moderation
    // records and may intentionally apply to other accounts on the same device.
    return { deleted: true, username, device: accountRow ? accountRow.device : null };
}

async function resetDatabaseAndBackups() {
    const tablesToClear = [
        "player_stats",
        "hwid_bans",
        "trusted_devices",
        "login_rate_limits",
        "users"
    ];

    await runDatabaseStatement("BEGIN IMMEDIATE TRANSACTION");

    try {
        for (const table of tablesToClear) {
            // Table names are a fixed server-owned allowlist above.
            await runDatabaseStatement(`DELETE FROM ${table}`);
        }


        await runDatabaseStatement("COMMIT");
    } catch (err) {
        try {
            await runDatabaseStatement("ROLLBACK");
        } catch {}

        throw err;
    }

    // Remove saved player-stat JSON backups from the persistent volume.
    for (const entry of fs.readdirSync(BACKUP_DIR, { withFileTypes: true })) {
        if (entry.isFile()) {
            fs.unlinkSync(path.join(BACKUP_DIR, entry.name));
        }
    }

    // Invalidate all existing authenticated sessions after a full wipe.
    if (typeof wss !== "undefined") {
        wss.clients.forEach(client => {
            try {
                client.close(4001, "Server data reset; please reconnect");
            } catch {}
        });
    }
}

function safeTokenEquals(candidate, expected) {
    if (typeof candidate !== "string" || !expected) return false;

    const a = Buffer.from(candidate, "utf8");
    const b = Buffer.from(expected, "utf8");

    return a.length === b.length &&
        crypto.timingSafeEqual(a, b);
}

let nextLoginRateLimitCleanupAt = 0;
async function loginRateLimitAllowed(key, maximum, windowMs) {
    const now = Date.now();
    const storedKey = sha(String(key || "unknown"));
    const result = await dbRunAsync(
        `INSERT INTO login_rate_limits(rate_key, window_started_at, hit_count)
         VALUES(?, ?, 1)
         ON CONFLICT(rate_key) DO UPDATE SET
            window_started_at = CASE
                WHEN ? - login_rate_limits.window_started_at >= ? THEN ?
                ELSE login_rate_limits.window_started_at
            END,
            hit_count = CASE
                WHEN ? - login_rate_limits.window_started_at >= ? THEN 1
                ELSE login_rate_limits.hit_count + 1
            END
         WHERE ? - login_rate_limits.window_started_at >= ?
            OR login_rate_limits.hit_count < ?`,
        [
            storedKey, now,
            now, windowMs, now,
            now, windowMs,
            now, windowMs, maximum
        ]
    );

    if (now >= nextLoginRateLimitCleanupAt) {
        nextLoginRateLimitCleanupAt = now + 6 * 60 * 60 * 1000;
        Promise.all([
            dbRunAsync("DELETE FROM login_rate_limits WHERE window_started_at < ?", [now - 48 * 60 * 60 * 1000]),
        ]).catch(err => console.error("[LOGIN] Rate-limit cleanup failed:", err.message));
    }

    return result.changes === 1;
}

function requestClientIp(req) {
    // Railway's edge proxy supplies X-Forwarded-For. The first value is the
    // originating client address when the deployment proxy overwrites it.
    const forwarded = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    return forwarded || req.socket.remoteAddress || "unknown";
}

function dbGetAsync(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, row) => err ? reject(err) : resolve(row || null));
    });
}

function dbRunAsync(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) reject(err);
            else resolve({ changes: this.changes, lastID: this.lastID });
        });
    });
}

function sanitizeDisplayText(value) {
    return String(value || "").replace(/[\r\n\t]/g, " ").slice(0, 254);
}
const server = http.createServer((req, res) => {
    const requestUrl = new URL(
        req.url,
        `http\://${req.headers.host || "localhost"}`
    );


    if (requestUrl.pathname === "/health" && req.method === "GET") {
        res.writeHead(200, {
            "Content-Type": "text/plain; charset=utf-8"
        });

        res.end("OK");
        return;
    }

    // ============================================================
    // ADMIN: DELETE ONE PLAYER ACCOUNT
    // Uses the same private ADMIN_RESET_TOKEN as the full database reset.
    // This page is administrator-only; players have no self-service route.
    // ============================================================

    if (requestUrl.pathname === "/admin/delete-account" && req.method === "GET") {
        if (!ADMIN_RESET_TOKEN) {
            res.writeHead(503, { "Content-Type": "text/plain; charset=utf-8" });
            res.end("Account deletion is disabled. Set ADMIN_RESET_TOKEN in the server environment to enable administrator tools.");
            return;
        }

        res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"
        });
        res.end(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wasteland Arena — Delete Player Account</title>
<style>body{font:16px system-ui,sans-serif;max-width:620px;margin:50px auto;padding:0 20px;background:#171717;color:#eee}main{border:1px solid #633;padding:24px;border-radius:12px;background:#222}label{display:block;margin:18px 0 6px}input{box-sizing:border-box;width:100%;padding:12px;background:#111;color:#fff;border:1px solid #777;border-radius:6px}button{margin-top:20px;padding:12px 18px;background:#a21d2b;color:#fff;border:0;border-radius:6px;font-weight:700;cursor:pointer}p{line-height:1.5}.warning{color:#ff9b9b;font-weight:700}a{color:#9cf}</style></head>
<body><main><h1>Delete one player account</h1>
<p class="warning">This permanently deletes the selected player's account and associated player data. This cannot be undone.</p>
<p>It removes their account, saved stats and JSON backup, trusted devices, and active sessions. It does not delete other players' data or the database schema.</p>
<form method="post" action="/admin/delete-account" onsubmit="return confirm('FINAL WARNING: permanently delete this player account and all associated data?');">
<label for="token">Admin reset token</label><input id="token" name="token" type="password" autocomplete="current-password" required>
<label for="username">Exact player username</label><input id="username" name="username" maxlength="20" autocomplete="off" required>
<label for="confirmation">Type DELETE followed by the exact username</label><input id="confirmation" name="confirmation" autocomplete="off" required>
<button type="submit">DELETE THIS PLAYER ACCOUNT</button></form>
<p><a href="/admin/reset">Back to database reset page</a></p></main></body></html>`);
        return;
    }

    if (requestUrl.pathname === "/admin/delete-account" && req.method === "POST") {
        if (!ADMIN_RESET_TOKEN) {
            res.writeHead(503, { "Content-Type": "text/plain; charset=utf-8" });
            res.end("Account deletion is disabled.");
            return;
        }

        let body = "";
        let tooLarge = false;
        req.on("data", chunk => {
            body += chunk.toString("utf8");
            if (body.length > 8192) {
                tooLarge = true;
                res.writeHead(413, { "Content-Type": "text/plain; charset=utf-8" });
                res.end("Request too large.");
                req.destroy();
            }
        });

        req.on("end", async () => {
            if (tooLarge) return;
            const form = new URLSearchParams(body);
            const token = form.get("token") || "";
            const username = String(form.get("username") || "").trim();
            const confirmation = form.get("confirmation") || "";

            if (!safeTokenEquals(token, ADMIN_RESET_TOKEN)) {
                res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
                res.end("Forbidden: invalid admin reset token.");
                return;
            }
            if (!username || username.length > 20 || confirmation !== `DELETE ${username}`) {
                res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
                res.end("Deletion cancelled: enter the exact username and type DELETE followed by that exact username.");
                return;
            }

            try {
                const result = await deletePlayerAccountAndData(username);
                res.writeHead(result.deleted ? 200 : 404, {
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff"
                });
                if (result.deleted) {
                    console.warn(`[ADMIN DELETE] Account and associated data deleted: ${result.username}`);
                    res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Account deleted</title></head><body style="font:16px system-ui;max-width:620px;margin:50px auto;padding:0 20px;background:#171717;color:#eee"><h1>Player account deleted</h1><p>Account <strong>${sanitizeDisplayText(result.username).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}</strong> and its associated database records and stat backup were deleted.</p><p><a style="color:#9cf" href="/admin/delete-account">Delete another account</a></p></body></html>`);
                } else {
                    res.end("<!doctype html><html><head><meta charset='utf-8'><title>Account not found</title></head><body style='font:16px system-ui;max-width:620px;margin:50px auto;padding:0 20px;background:#171717;color:#eee'><h1>Account not found</h1><p>No account matched that username. No data was deleted.</p><p><a style='color:#9cf' href='/admin/delete-account'>Return</a></p></body></html>");
                }
            } catch (err) {
                console.error("[ADMIN DELETE] Failed:", err);
                res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
                res.end("Account deletion failed. Check the server logs. Database changes are rolled back if the deletion transaction fails.");
            }
        });
        return;
    }

    if (requestUrl.pathname === "/admin/reset" && req.method === "GET") {
        if (!ADMIN_RESET_TOKEN) {
            res.writeHead(503, {
                "Content-Type": "text/plain; charset=utf-8"
            });

            res.end(
                "Database reset is disabled. Set ADMIN_RESET_TOKEN in the server environment to enable it."
            );

            return;
        }

        res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store"
        });

        res.end(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Wasteland Arena — Database Reset</title>
<style>body{font:16px system-ui,sans-serif;max-width:620px;margin:50px auto;padding:0 20px;background:#171717;color:#eee}main{border:1px solid #633;padding:24px;border-radius:12px;background:#222}label{display\:block;margin:18px 0 6px}input{box-sizing\:border-box;width:100%;padding:12px;background:#111;color:#fff;border:1px solid #777;border-radius:6px}button{margin-top:20px;padding:12px 18px;background:#a21d2b;color:#fff;border:0;border-radius:6px;font-weight:700;cursor\:pointer}p{line-height:1.5}.warning{color:#ff9b9b;font-weight:700}</style></head>
<body><main><h1>Reset game database</h1>
<p class="warning">This permanently deletes all accounts, player stats, hardware bans, trusted devices, and JSON stat backups.</p>
<p>This does not delete the database schema. Players will need to register again. This action cannot be undone.</p>
<p><a href="/admin/delete-account" style="color:#9cf">Delete one player's account instead</a></p>
<form method="post" action="/admin/reset" onsubmit="return confirm('FINAL WARNING: permanently erase all game data?');">
<label for="token">Admin reset token</label><input id="token" name="token" type="password" autocomplete="current-password" required>
<label for="confirmation">Type RESET ALL DATA to confirm</label><input id="confirmation" name="confirmation" required autocomplete="off">
<button type="submit">DELETE ALL GAME DATA</button></form></main></body></html>`);

        return;
    }

    if (requestUrl.pathname === "/admin/reset" && req.method === "POST") {
        if (!ADMIN_RESET_TOKEN) {
            res.writeHead(503, {
                "Content-Type": "text/plain; charset=utf-8"
            });

            res.end("Database reset is disabled.");
            return;
        }

        let body = "";

        req.on("data", chunk => {
            body += chunk.toString("utf8");

            if (body.length > 8192) req.destroy();
        });

        req.on("end", async () => {
            const form = new URLSearchParams(body);
            const token = form.get("token") || "";
            const confirmation = form.get("confirmation") || "";

            if (!safeTokenEquals(token, ADMIN_RESET_TOKEN)) {
                res.writeHead(403, {
                    "Content-Type": "text/plain; charset=utf-8"
                });

                res.end("Forbidden: invalid admin reset token.");
                return;
            }

            if (confirmation !== "RESET ALL DATA") {
                res.writeHead(400, {
                    "Content-Type": "text/plain; charset=utf-8"
                });

                res.end("Reset cancelled: confirmation phrase did not match.");
                return;
            }

            try {
                await resetDatabaseAndBackups();

                console.warn(
                    "[ADMIN RESET] All game data and stat backups were deleted by explicit admin action."
                );

                res.writeHead(200, {
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "no-store"
                });

                res.end("<!doctype html><html><head><meta charset='utf-8'><title>Reset complete</title></head><body style='font:16px system-ui;max-width:620px;margin:50px auto;padding:0 20px'><h1>Database reset complete</h1><p>All player accounts, game data, hardware bans, account bans, moderator assignments, trusted devices, and JSON stat backups were cleared. The database tables remain ready for new registrations.</p><p>You can close this page.</p></body></html>");
            } catch (err) {
                console.error("[ADMIN RESET] Failed:", err);

                res.writeHead(500, {
                    "Content-Type": "text/plain; charset=utf-8"
                });

                res.end(
                    "Database reset failed. Check the server logs; the transaction was rolled back if the database deletion failed."
                );
            }
        });

        return;
    }

    res.writeHead(200, {
        "Content-Type": "text/plain; charset=utf-8"
    });

    res.end("Auth server online");
});
// ============================================================
// WEBSOCKET SERVER
// ============================================================

const wss = new WebSocketServer({
    server
});

wss.on(
    "connection",
    (ws, request) => {
        ws.loginGeneration = 0;
        ws.on("close", () => { ws.loginGeneration++; ws.authenticated = false; ws.username = null; ws.secret = null; });
        ws.on("error", err => console.warn("[AUTH SOCKET]", err.message));
        ws.clientIp = request ? requestClientIp(request) : "unknown";
        console.log("🔌 WebSocket client connected");

        // ====================================================
        // MESSAGE
        // ====================================================

        ws.on("message", async (msg) => {
            let data;

            try {
                data = JSON.parse(msg.toString());
            } catch {
                console.log("⚠️ Invalid JSON received");
                return;
            }

            if (!data || typeof data !== "object" || Array.isArray(data)) return;
            const type = String(data.type || "").trim();
            const username = String(data.username || "").trim();
            // Accept both field spellings so clients using camelCase do not
            // accidentally register a NULL password hash and become unable to log in.
            const password_hash = typeof data.password_hash === "string"
                ? data.password_hash
                : (typeof data.passwordHash === "string" ? data.passwordHash : "");
            const json = data.json;
            const sig = data.sig;
            const secret = data.secret;
            const device = data.device;

            if (!type || !username) {
                if (type === "STATS_LOAD" || type === "STATS_SAVE") {
                    if (ws.readyState === 1) ws.send(JSON.stringify({
                        type: type + "_RESP", success: false, json: "{}",
                        requestId: typeof data.requestId === "string" ? data.requestId : "",
                        message: "Username required."
                    }));
                    return;
                }
                if (type === "REGISTER" || type === "LOGIN") {
                    ws.send(JSON.stringify({
                        type: type === "REGISTER" ? "REGISTER_RESP" : "LOGIN_RESP",
                        success: false,
                        message: "Enter a username and password."
                    }));
                }
                return;
            }

            // DEVICE_REGISTER uses a per-device RSA proof and the account secret,
            // not the generic HMAC `sig` field used by other message types.
            if (type === "DEVICE_REGISTER") {
                handleDeviceRegistration(ws, data);
                return;
            }

            // ====================================================
            // SECURITY
            // ====================================================

            // Stats and tier requests authenticate using the stored account secret.
            if (!["REGISTER", "LOGIN", "TIER_LOAD", "TIER_PROMOTE", "STATS_LOAD", "STATS_SAVE"].includes(type)) {
                if (!ws.authenticated || ws.username !== username) return;
            }

            // ====================================================
            // ====================================================
            // REGISTER
            // ====================================================

            if (type === "REGISTER") {
                const usernameValidation = validateRegistrationUsername(username);
                if (!usernameValidation.ok) {
                    sendRegistrationFailure(ws, usernameValidation.message);
                    return;
                }

                const canonicalUsername = usernameValidation.username;
                if (!password_hash || password_hash.length > 512) {
                    sendRegistrationFailure(ws, "A valid password is required.");
                    return;
                }

                // Query the authoritative account database so duplicate names
                // receive a stable response. The unique index is the race guard.
                db.get(
                    `SELECT username FROM users WHERE username = ? COLLATE NOCASE LIMIT 1`,
                    [canonicalUsername],
                    (lookupErr, existingUser) => {
                        if (lookupErr) {
                            console.error("[REGISTER] Username lookup failed:", lookupErr.message);
                            sendRegistrationFailure(ws, "Registration is temporarily unavailable. Please try again.");
                            return;
                        }

                        if (existingUser) {
                            sendRegistrationFailure(ws, "Username already exists. Please choose another username or log in.");
                            return;
                        }

                        const s = makeSecret();
                        db.run(
                            `INSERT INTO users(username, password_hash, secret, device)
                             VALUES(?,?,?,?)`,
                            [canonicalUsername, password_hash, s, device],
                            err => {
                                if (err) {
                                    const usernameExists =
                                        err.code === "SQLITE_CONSTRAINT" &&
                                        (/users\.username/i.test(err.message) ||
                                         /idx_users_username_nocase/i.test(err.message) ||
                                         /UNIQUE constraint failed: users\.username/i.test(err.message));
                                    const message = usernameExists
                                        ? "Username already exists. Please choose another username or log in."
                                        : "Registration failed. Please try again.";

                                    console.error(
                                        "[REGISTER]",
                                        usernameExists ? "Duplicate username:" : "Registration failed:",
                                        canonicalUsername,
                                        err.message
                                    );
                                    sendRegistrationFailure(ws, message);
                                    return;
                                }

                                console.log("Registered user:", canonicalUsername);
                                if (ws.readyState === 1) {
                                    ws.send(JSON.stringify({
                                        type: "REGISTER_RESP",
                                        success: true,
                                        secret: s,
                                        message: "Registration successful."
                                    }));
                                }
                            }
                        );
                    }
                );
                return;
            }

            // ====================================================
            // LOGIN
            // ====================================================

            if (type === "LOGIN") {
                const generation = ++ws.loginGeneration;
                const currentLogin = () => ws.readyState === 1 && ws.loginGeneration === generation;
                // A failed re-login must not retain a prior session identity.
                ws.authenticated = false;
                ws.username = null;
                ws.secret = null;

                if (!password_hash || password_hash.length > 512) {
                    if (currentLogin()) ws.send(JSON.stringify({
                        type: "LOGIN_RESP",
                        success: false,
                        message: "Enter a valid username and password."
                    }));
                    return;
                }

                // Server-side login throttling. Counters persist in SQLite.
                try {
                    const ipAllowed = await loginRateLimitAllowed(
                        `login-ip:${ws.clientIp || "unknown"}`,
                        30,
                        60 * 1000
                    );
                    const accountAllowed = await loginRateLimitAllowed(
                        `login-account:${username.toLocaleLowerCase()}`,
                        20,
                        15 * 60 * 1000
                    );

                    if (!ipAllowed || !accountAllowed) {
                        if (currentLogin()) ws.send(JSON.stringify({
                            type: "LOGIN_RESP",
                            success: false,
                            message: "Too many login attempts. Please wait before trying again."
                        }));
                        return;
                    }
                } catch (rateLimitErr) {
                    console.error("[LOGIN] Rate-limit check failed:", rateLimitErr.message);
                    if (currentLogin()) ws.send(JSON.stringify({
                        type: "LOGIN_RESP",
                        success: false,
                        message: "Login is temporarily unavailable. Please try again."
                    }));
                    return;
                }

                isHWIDBanned(device, (reason) => {
                    if (!currentLogin()) return;
                    if (reason) {
                        if (currentLogin()) ws.send(JSON.stringify({
                            type: "LOGIN_RESP",
                            success: false,
                            message: "HWID BANNED: " + reason
                        }));

                        return;
                    }

                    db.get(
                        `
                        SELECT
                            password_hash,
                            secret,
                            cheat_flags,
                            device
                        FROM users
                        WHERE username=?
                        `,
                        [username],
                        (e, row) => {
                            if (!currentLogin()) return;
                            if (e) {
                                console.error("[LOGIN] Account lookup failed:", e.message);
                                if (currentLogin()) ws.send(JSON.stringify({
                                    type: "LOGIN_RESP",
                                    success: false,
                                    message: "Login is temporarily unavailable. Please try again."
                                }));
                                return;
                            }

                            if (!row || row.password_hash !== password_hash) {
                                if (currentLogin()) ws.send(JSON.stringify({
                                    type: "LOGIN_RESP",
                                    success: false,
                                    message: "Incorrect username or password."
                                }));

                                return;
                            }

                            // Bind the account to its first device only when
                            // no device has been recorded. A different device
                            // is not evidence of cheating and must not be banned.
                            if (!row.device && device) {
                                db.run(
                                    `UPDATE users SET device=? WHERE username=?`,
                                    [device, username],
                                    bindErr => {
                                        if (bindErr) {
                                            console.error(
                                                "[LOGIN] Could not save initial device:",
                                                bindErr.message
                                            );
                                        }
                                    }
                                );
                            }
                            if (Number(row.cheat_flags) >= 3) {
                                if (currentLogin()) ws.send(JSON.stringify({type: "LOGIN_RESP", success: false, message: "Account banned."}));
                                return;
                            }
                            ws.username = username;
                            ws.secret = row.secret;
                            ws.authenticated = true;
                            if (currentLogin()) ws.send(JSON.stringify({
                                type: "LOGIN_RESP",
                                success: true,
                                message: "Login successful.",
                                secret: row.secret,
                                flags: row.cheat_flags
                            }));
                        }
                    );
                });

                return;
            }

            // ====================================================
            // STATS SAVE
            // ====================================================

            if (type === "STATS_SAVE" || type === "STATS_LOAD") {
                const saving = type === "STATS_SAVE";
                const requestId = typeof data.requestId === "string" ? data.requestId : "";
                const respond = (success, message, payload = "{}") => {
                    if (ws.readyState !== 1) return;
                    ws.send(JSON.stringify(saving
                        ? { type: "STATS_SAVE_RESP", success, requestId, message }
                        : { type: "STATS_LOAD_RESP", success, requestId, message, json: payload }));
                };
                const accountSecret = typeof secret === "string" && secret ? secret :
                    (ws.authenticated && ws.username === username ? ws.secret : "");
                try {
                    const user = await dbGetAsync(`SELECT secret, cheat_flags, device,
                        EXISTS(SELECT 1 FROM hwid_bans WHERE hwid = users.device) AS device_banned
                        FROM users WHERE username = ?`, [username]);
                    if (!user || !safeTokenEquals(accountSecret, user.secret)) {
                        respond(false, "Account authentication failed. Please log in again.");
                        return;
                    }
                    if (Number(user.cheat_flags) >= 3 || user.device_banned) {
                        respond(false, "Account or device banned.");
                        return;
                    }
                    const row = await dbGetAsync("SELECT json FROM player_stats WHERE username = ?", [username]);
                    if (!saving) {
                        respond(true, "Stats loaded.", row ? row.json : "{}");
                        return;
                    }
                    if (typeof json !== "string" || json.length > 1_000_000 ||
                        !safeTokenEquals(sig, sign(json, user.secret))) {
                        respond(false, "Invalid stats payload or signature.");
                        return;
                    }
                    let newS, oldS;
                    try {
                        newS = JSON.parse(json);
                        oldS = row ? JSON.parse(row.json) : {};
                    } catch {
                        respond(false, "Invalid stats JSON.");
                        return;
                    }
                    const fields = ["kills", "bossKills", "bloodShards", "timeSurvived", "damageTaken", "xp"];
                    if (!newS || typeof newS !== "object" || Array.isArray(newS) ||
                        fields.some(k => !Number.isFinite(newS[k]) || newS[k] < 0) ||
                        ["kills", "bossKills", "bloodShards"].some(k => !Number.isSafeInteger(newS[k]))) {
                        respond(false, "Invalid stat values.");
                        return;
                    }
                    if (row && row.json === json) {
                        respond(true, "Stats already saved.");
                        return;
                    }
                    if (isImpossible(oldS, newS)) {
                        flag(username, "IMPOSSIBLE_PROGRESS");
                        respond(false, "Stats rejected by progress validation.");
                        return;
                    }
                    // Compare the previous snapshot and recheck credentials in the write.
                    // A concurrent change must not silently overwrite a newer snapshot.
                    const result = await dbRunAsync(`INSERT INTO player_stats(username, json)
                        SELECT username, ? FROM users WHERE username = ? AND secret = ?
                        AND COALESCE(cheat_flags, 0) < 3
                        AND NOT EXISTS(SELECT 1 FROM hwid_bans WHERE hwid = users.device)
                        ON CONFLICT(username) DO UPDATE SET json = excluded.json
                        WHERE player_stats.json = ?`, [json, username, accountSecret, row ? row.json : null]);
                    if (result.changes !== 1) {
                        respond(false, "Stats changed concurrently or account unavailable. Retry save.");
                        return;
                    }
                    // The stats row is authoritative; the hash is auxiliary metadata.
                    try {
                        await dbRunAsync("UPDATE users SET last_stats_hash = ? WHERE username = ? AND secret = ? AND EXISTS (SELECT 1 FROM player_stats WHERE username = users.username AND json = ?)",
                            [sha(json), username, accountSecret, json]);
                        const backupName = `${username}.json`;
                        if (path.basename(backupName) === backupName) {
                            const latest = await dbGetAsync("SELECT json FROM player_stats WHERE username = ?", [username]);
                            if (latest && latest.json === json) fs.writeFileSync(path.join(BACKUP_DIR, backupName), json);
                        }
                    } catch (err) {
                        console.error("[STATS] Auxiliary hash or backup failed:", err.message);
                    }
                    respond(true, "Stats saved.");
                } catch (err) {
                    console.error("[STATS] Database operation failed:", err.message);
                    respond(false, "Stats service temporarily unavailable. Please retry.");
                }
                return;
            }

            // ====================================================
            // TIER LOAD
            // ====================================================

            // Persistent tier progression, using saved stats only.
            if (type === "TIER_LOAD" || type === "TIER_PROMOTE") {
                const sessionSecret = typeof secret === "string" && secret ? secret :
                    (ws.authenticated && ws.username === username ? ws.secret : "");
                const failTier = message => {
                    if (ws.readyState === 1) ws.send(JSON.stringify({ type: "TIER_RESP", success: false, tier: 0, message }));
                };
                try {
                    const account = await dbGetAsync("SELECT secret, cheat_flags FROM users WHERE username = ?", [username]);
                    if (!account || !safeTokenEquals(sessionSecret, account.secret)) {
                        failTier("Account authentication failed. Please log in again.");
                        return;
                    }
                    if (Number(account.cheat_flags) >= 3) {
                        failTier("Account banned.");
                        return;
                    }
                    if (type === "TIER_PROMOTE" && Number.isInteger(data.tier) && data.tier >= 1 && data.tier < 7) {
                        const req = TIER_REQUIREMENTS[data.tier - 1];
                        // Atomic compare-and-increment prevents duplicate promotion requests.
                        await dbRunAsync(`UPDATE users SET tier = tier + 1
                            WHERE username = ? AND secret = ? AND tier = ?
                            AND EXISTS (SELECT 1 FROM player_stats
                                WHERE username = users.username AND
                                CASE WHEN json_valid(json) THEN
                                    json_type(json, '$.bossKills') IN ('integer','real') AND
                                    json_type(json, '$.bloodShards') IN ('integer','real') AND
                                    json_type(json, '$.timeSurvived') IN ('integer','real') AND
                                    json_extract(json, '$.bossKills') >= ? AND
                                    json_extract(json, '$.bloodShards') >= ? AND
                                    json_extract(json, '$.timeSurvived') >= ?
                                ELSE 0 END)`,
                            [username, sessionSecret, data.tier, req[0], req[1], req[2] * 60]);
                    }
                    const row = await dbGetAsync("SELECT tier FROM users WHERE username = ? AND secret = ?", [username, sessionSecret]);
                    if (!row) { failTier("Account no longer available."); return; }
                    if (ws.readyState !== 1) return;
                    const tier = row.tier;
                    ws.send(JSON.stringify({ type: "TIER_RESP", success: true, tier, sig: sign("TIER_" + tier, sessionSecret) }));
                } catch (err) {
                    console.error("[TIER] Database operation failed:", err.message);
                    failTier("Tier service temporarily unavailable. Please try again.");
                }
                return;
            }
        }); // End ws.on("message")
    } // End wss.on("connection")
);


// ============================================================
// WEBSOCKET ERROR HANDLING
// ============================================================

wss.on("error", err => {
    console.error("❌ WebSocket server error:", err);
});

// ============================================================
// HTTP SERVER ERROR HANDLING
// ============================================================

server.on("error", err => {
    console.error("❌ HTTP server error:", err);
});

// ============================================================
// START SERVER
// ============================================================

const PORT = process.env.PORT || 3000;

server.listen(PORT, "0.0.0.0", () => {
    console.log("==========================================");
    console.log("🚀 Auth server running on port", PORT);
    console.log("🌐 Listening on 0.0.0.0");
    console.log("📁 SQLite database:", DB_PATH);
    console.log("📁 Backups:", BACKUP_DIR);
    console.log("❤️ Health endpoint:", "/health");
    console.log("==========================================");
});

// ============================================================
// GRACEFUL SHUTDOWN
// ============================================================

let shuttingDown = false;

function shutdown(signal) {
    if (shuttingDown) {
        return;
    }

    shuttingDown = true;

    console.log("==========================================");
    console.log(`🛑 ${signal} received.`);
    console.log("🛑 Beginning graceful shutdown...");

    // Stop accepting new HTTP/WebSocket connections.
    server.close(() => {
        console.log("✅ HTTP/WebSocket server closed.");

        // Force SQLite WAL data back into the main database
        // before closing.
        db.run("PRAGMA wal_checkpoint(FULL)", err => {
            if (err) {
                console.error(
                    "⚠️ SQLite WAL checkpoint error:",
                    err.message
                );
            } else {
                console.log("✅ SQLite WAL checkpoint completed.");
            }

            db.close(closeErr => {
                if (closeErr) {
                    console.error("❌ SQLite close error:", closeErr);
                    process.exit(1);
                }

                console.log("✅ SQLite database closed safely.");
                console.log("🛑 Server shutdown complete.");
                console.log("==========================================");

                process.exit(0);
            });
        });
    });

    // Safety timeout: don't leave the container hanging indefinitely.
    setTimeout(() => {
        console.error("⚠️ Forced shutdown after timeout.");
        process.exit(1);
    }, 10000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));  
