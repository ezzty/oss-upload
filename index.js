const OSS = require('ali-oss');
const crypto = require('crypto');
const { PassThrough } = require('stream');

// ================= 配置与环境变量 =================
const requiredEnvVars = [
    'AUTH_PASS', 'OSS_ACCESS_KEY_ID', 'OSS_ACCESS_KEY_SECRET',
    'JWT_SECRET', 'OSS_BUCKET', 'CDN_DOMAIN', 'AUTH_USER', 'OSS_REGION'
];

for (const key of requiredEnvVars) {
    if (!process.env[key]) {
        console.error(`❌ FATAL: Missing required environment variable: ${key}`);
        process.exit(1);
    }
}

const failConfig = (message) => {
    console.error(`❌ FATAL: ${message}`);
    process.exit(1);
};

if (process.env.AUTH_USER.includes('.')) {
    failConfig('AUTH_USER must not contain "." because it is reserved by the token format.');
}
if (Buffer.byteLength(process.env.AUTH_PASS, 'utf8') < 16) {
    failConfig('AUTH_PASS must be at least 16 bytes.');
}
if (Buffer.byteLength(process.env.JWT_SECRET, 'utf8') < 32) {
    failConfig('JWT_SECRET must be at least 32 bytes.');
}
if (process.env.AUTH_PASS === process.env.AUTH_USER || process.env.AUTH_PASS === process.env.JWT_SECRET) {
    failConfig('AUTH_PASS must be different from AUTH_USER and JWT_SECRET.');
}

const CONFIG = {
    AUTH_USER: process.env.AUTH_USER,
    AUTH_PASS: process.env.AUTH_PASS,
    JWT_SECRET: process.env.JWT_SECRET,
    OSS: {
        region: process.env.OSS_REGION,
        accessKeyId: process.env.OSS_ACCESS_KEY_ID,
        accessKeySecret: process.env.OSS_ACCESS_KEY_SECRET,
        bucket: process.env.OSS_BUCKET
    },
    CDN_DOMAIN: process.env.CDN_DOMAIN,
    SECURITY: {
        TOKEN_EXPIRY_MS: 2 * 60 * 60 * 1000,   // 2 小时（缩短被盗窗口）
        MAX_FILE_SIZE: 20 * 1024 * 1024,
        MAX_LOGIN_BODY_SIZE: 4 * 1024,
        MAX_LOGIN_ATTEMPTS: 5,
        LOCK_DURATION_MS: 15 * 60 * 1000,
        CLEANUP_INTERVAL_MS: 60 * 60 * 1000,
        // 🆕 指数退避
        BACKOFF_BASE_MS: 500,
        BACKOFF_EXP: 3,
        BACKOFF_CAP_MS: 120000,
        // 🆕 PoW 工作量证明
        POW_DIFFICULTY: 4,
        POW_TTL_MS: 5 * 60 * 1000,
        MAX_POW_CHALLENGES: 1000,
        MAX_CHALLENGE_ISSUES_PER_WINDOW: 10,
        CHALLENGE_ISSUE_WINDOW_MS: 60 * 1000,
        MAX_TRACKED_CLIENTS: 1000,
        // 🆕 上传配额（per-token 每日限额）
        UPLOAD_DAILY_LIMIT: 299
    }
};

// 🌐 CDN 域名标准化
function normalizeCdnDomain(domain) {
    let parsed;
    try {
        parsed = new URL(domain);
    } catch (e) {
        throw new Error('CDN_DOMAIN must be a valid URL.');
    }
    if (parsed.protocol !== 'https:') {
        throw new Error('CDN_DOMAIN must use HTTPS.');
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash ||
        (parsed.pathname && parsed.pathname !== '/')) {
        throw new Error('CDN_DOMAIN must contain only the HTTPS origin.');
    }
    return parsed.origin;
}

try {
    CONFIG.CDN_DOMAIN = normalizeCdnDomain(CONFIG.CDN_DOMAIN);
} catch (e) {
    console.error(`❌ FATAL: ${e.message}`);
    process.exit(1);
}

// 🛡 文件类型白名单
const ALLOWED_MIME_TYPES = new Set([
    'image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/bmp'
]);

const EXT_MAP = {
    'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif',
    'image/webp': '.webp', 'image/bmp': '.bmp'
};

// 🛡 魔数检测
const detectFileType = (buf) => {
    const len = buf.length;
    if (len >= 3 && buf[0]===0xFF && buf[1]===0xD8 && buf[2]===0xFF) return 'image/jpeg';
    if (len >= 8 && buf[0]===0x89 && buf[1]===0x50 && buf[2]===0x4E && buf[3]===0x47 &&
        buf[4]===0x0D && buf[5]===0x0A && buf[6]===0x1A && buf[7]===0x0A) return 'image/png';
    if (len >= 6 && buf[0]===0x47 && buf[1]===0x49 && buf[2]===0x46 && buf[3]===0x38 &&
        (buf[4]===0x39 || buf[4]===0x37) && buf[5]===0x61) return 'image/gif';
    if (len >= 12 && buf[0]===0x52 && buf[1]===0x49 && buf[2]===0x46 && buf[3]===0x46 &&
        buf[8]===0x57 && buf[9]===0x45 && buf[10]===0x42 && buf[11]===0x50) return 'image/webp';
    if (len >= 6 && buf[0]===0x42 && buf[1]===0x4D && (buf[2]|buf[3]|buf[4]|buf[5]) !== 0) return 'image/bmp';
    return null;
};

// 🛡 无损元数据剥离（零依赖、不重编码像素，仅移除隐私元数据段）
// - JPEG: 移除 APP1(EXIF/XMP)、APP3~APP13(IPTC 等)、APP15、COM；保留 JFIF(APP0)、ICC Profile(APP2)、Adobe(APP14) 及全部图像编码段。
//         若原图含非正常方向(Orientation 2..8)，回写 36 字节极简 EXIF 头仅保留 Orientation，防止手机竖拍图方向错乱。
// - PNG:  移除 eXIf、tEXt、zTXt、iTXt、tIME；保留 IHDR/PLTE/IDAT/IEND 及色彩/APNG 块。
// - WebP: 移除 EXIF、XMP 块，清除 VP8X 标志位并修正 RIFF 长度；保留 ICCP/ALPH/ANIM 等块。
const readJpegOrientation = (payload) => {
    if (payload.length < 14) return 1;
    if (payload[0] !== 0x45 || payload[1] !== 0x78 || payload[2] !== 0x69 ||
        payload[3] !== 0x66 || payload[4] !== 0x00 || payload[5] !== 0x00) {
        return 1;
    }
    const tiff = payload.subarray(6);
    const isLE = tiff[0] === 0x49 && tiff[1] === 0x49; // 'II'
    const isBE = tiff[0] === 0x4D && tiff[1] === 0x4D; // 'MM'
    if (!isLE && !isBE) return 1;
    const readU16 = (off) => isLE ? tiff.readUInt16LE(off) : tiff.readUInt16BE(off);
    const readU32 = (off) => isLE ? tiff.readUInt32LE(off) : tiff.readUInt32BE(off);
    if (readU16(2) !== 42) return 1;
    const ifd0 = readU32(4);
    if (ifd0 + 2 > tiff.length) return 1;
    const count = readU16(ifd0);
    for (let i = 0; i < count; i++) {
        const entryOff = ifd0 + 2 + i * 12;
        if (entryOff + 12 > tiff.length) break;
        if (readU16(entryOff) === 0x0112) { // Orientation tag
            const val = readU16(entryOff + 8);
            return (val >= 1 && val <= 8) ? val : 1;
        }
    }
    return 1;
};

const buildMinimalOrientationApp1 = (orientation) => Buffer.from([
    0xFF, 0xE1, 0x00, 0x22,                   // APP1 marker + length (34)
    0x45, 0x78, 0x69, 0x66, 0x00, 0x00,       // "Exif\0\0"
    0x4D, 0x4D, 0x00, 0x2A,                   // TIFF Big-Endian ('MM') + magic 42
    0x00, 0x00, 0x00, 0x08,                   // IFD0 offset = 8
    0x00, 0x01,                               // IFD0 entry count = 1
    0x01, 0x12, 0x00, 0x03,                   // Tag 0x0112 (Orientation), Type SHORT (3)
    0x00, 0x00, 0x00, 0x01,                   // Count = 1
    0x00, orientation & 0xFF, 0x00, 0x00,     // Value = orientation
    0x00, 0x00, 0x00, 0x00                    // Next IFD offset = 0
]);

const ICC_HEADER = Buffer.from('ICC_PROFILE\0', 'ascii');

const stripJpegMetadata = (buf) => {
    if (buf.length < 4 || buf[0] !== 0xFF || buf[1] !== 0xD8) return buf;
    const chunks = [];
    let orientation = 1;
    let pos = 2;

    while (pos < buf.length) {
        if (buf[pos] !== 0xFF) return buf; // 结构异常，安全回退原图
        let markerPos = pos + 1;
        while (markerPos < buf.length && buf[markerPos] === 0xFF) markerPos++;
        if (markerPos >= buf.length) return buf;
        const marker = buf[markerPos];

        if (marker === 0xDA) {
            chunks.push(buf.subarray(pos));
            break;
        }
        if (marker === 0xD9) {
            chunks.push(buf.subarray(pos, markerPos + 1));
            break;
        }
        if ((marker >= 0xD0 && marker <= 0xD8) || marker === 0x01) {
            chunks.push(buf.subarray(pos, markerPos + 1));
            pos = markerPos + 1;
            continue;
        }

        if (markerPos + 3 > buf.length) return buf;
        const segLen = buf.readUInt16BE(markerPos + 1);
        if (segLen < 2) return buf;
        const segEnd = markerPos + 1 + segLen;
        if (segEnd > buf.length) return buf;

        const payload = buf.subarray(markerPos + 3, segEnd);
        if (marker === 0xE1) {
            if (orientation === 1) orientation = readJpegOrientation(payload);
        } else if (marker === 0xE2) {
            if (payload.length >= ICC_HEADER.length && payload.subarray(0, ICC_HEADER.length).equals(ICC_HEADER)) {
                chunks.push(buf.subarray(pos, segEnd));
            }
        } else if (marker === 0xFE || (marker >= 0xE3 && marker <= 0xEF && marker !== 0xEE)) {
            // 剥离 COM (0xFE)、APP3~APP13 (含 IPTC)、APP15；保留 APP14 (Adobe 色彩空间)
        } else {
            chunks.push(buf.subarray(pos, segEnd));
        }

        pos = segEnd;
    }

    const head = [buf.subarray(0, 2)]; // SOI
    if (orientation >= 2 && orientation <= 8) {
        head.push(buildMinimalOrientationApp1(orientation));
    }
    return Buffer.concat([...head, ...chunks]);
};

const PNG_STRIP_CHUNKS = new Set(['eXIf', 'tEXt', 'zTXt', 'iTXt', 'tIME']);

const stripPngMetadata = (buf) => {
    if (buf.length < 8) return buf;
    const chunks = [buf.subarray(0, 8)];
    let pos = 8;
    let stripped = false;
    while (pos + 12 <= buf.length) {
        const dataLen = buf.readUInt32BE(pos);
        const totalLen = 12 + dataLen;
        if (pos + totalLen > buf.length) return buf;
        const type = buf.toString('ascii', pos + 4, pos + 8);
        if (PNG_STRIP_CHUNKS.has(type)) {
            stripped = true;
        } else {
            chunks.push(buf.subarray(pos, pos + totalLen));
        }
        pos += totalLen;
        if (type === 'IEND') break;
    }
    return stripped ? Buffer.concat(chunks) : buf;
};

const stripWebpMetadata = (buf) => {
    if (buf.length < 12) return buf;
    const chunks = [];
    let pos = 12;
    let stripped = false;
    while (pos + 8 <= buf.length) {
        const fourcc = buf.toString('ascii', pos, pos + 4);
        const chunkSize = buf.readUInt32LE(pos + 4);
        const paddedSize = chunkSize + (chunkSize & 1);
        const totalLen = 8 + paddedSize;
        if (pos + totalLen > buf.length) return buf;
        if (fourcc === 'EXIF' || fourcc === 'XMP ') {
            stripped = true;
        } else {
            chunks.push(Buffer.from(buf.subarray(pos, pos + totalLen)));
        }
        pos += totalLen;
    }
    if (!stripped) return buf;
    if (chunks.length > 0 && chunks[0].length >= 18 && chunks[0].toString('ascii', 0, 4) === 'VP8X') {
        chunks[0][8] &= ~0x0C;
    }
    const payload = Buffer.concat(chunks);
    const header = Buffer.alloc(12);
    header.write('RIFF', 0, 4, 'ascii');
    header.writeUInt32LE(4 + payload.length, 4);
    header.write('WEBP', 8, 4, 'ascii');
    return Buffer.concat([header, payload]);
};

const stripMetadata = (buf, mime) => {
    try {
        if (mime === 'image/jpeg') return stripJpegMetadata(buf);
        if (mime === 'image/png') return stripPngMetadata(buf);
        if (mime === 'image/webp') return stripWebpMetadata(buf);
    } catch (e) {
        console.warn('⚠️ stripMetadata fallback:', e.message);
    }
    return buf;
};

// ================= 初始化 OSS =================
const ossClient = new OSS({
    region: CONFIG.OSS.region,
    accessKeyId: CONFIG.OSS.accessKeyId,
    accessKeySecret: CONFIG.OSS.accessKeySecret,
    bucket: CONFIG.OSS.bucket
});

// ================= 工具函数 =================
// 用 Map 而非普通对象：天然免疫原型污染（X-Forwarded-For 传 __proto__ 不会污染 Object.prototype）
const loginAttempts = new Map();
const MAX_TRACKED_IPS = 1000;
const challengeIssues = new Map();
const TRUST_PROXY_HEADERS = process.env.TRUST_PROXY_HEADERS === 'true';

// 只接受形如 IPv4 / IPv6 的值，杜绝 __proto__、constructor 等特殊键
const isValidIp = (ip) =>
    typeof ip === 'string' &&
    (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) || ip.includes(':')) &&
    ip.length <= 45;

// 惰性清理：在每次 /login 时顺带做，不依赖 setInterval
// （FC 实例空闲会被冻结、销毁会丢定时器，全局定时器在 FC 里不可靠）
const cleanupLoginAttempts = (now) => {
    if (loginAttempts.size < MAX_TRACKED_IPS) return;
    for (const [ip, record] of loginAttempts) {
        if (now - (record.lastAccess || 0) > CONFIG.SECURITY.CLEANUP_INTERVAL_MS) {
            loginAttempts.delete(ip);
        }
    }
    // 仍然超限：丢弃最旧的一半，给内存兜底
    if (loginAttempts.size >= MAX_TRACKED_IPS) {
        const entries = [...loginAttempts.entries()].sort((a, b) => a[1].lastAccess - b[1].lastAccess);
        for (let i = 0; i < entries.length / 2; i++) loginAttempts.delete(entries[i][0]);
    }
};

const genToken = () => {
    const exp = Date.now() + CONFIG.SECURITY.TOKEN_EXPIRY_MS;
    const jti = crypto.randomBytes(8).toString('hex');
    const payload = `${CONFIG.AUTH_USER}.${exp}.${jti}`;
    const signature = crypto.createHmac('sha256', CONFIG.JWT_SECRET).update(payload).digest('hex');
    return `${payload}.${signature}`;
};

const checkToken = (t) => {
    if (!t || typeof t !== 'string') return false;
    try {
        const parts = t.split('.');
        if (parts.length !== 4) return false;
        const [u, e, jti, signature] = parts;
        const payloadToVerify = `${u}.${e}.${jti}`;
        const expectedSig = crypto.createHmac('sha256', CONFIG.JWT_SECRET).update(payloadToVerify).digest('hex');
        // 必须先校验 64 位 hex，再按 hex 解码；否则 length 不等会抛异常走 catch，掩盖真实原因
        if (!/^[0-9a-f]{64}$/.test(signature)) return false;
        if (!crypto.timingSafeEqual(Buffer.from(expectedSig, 'hex'), Buffer.from(signature, 'hex'))) return false;
        const expiry = parseInt(e, 10);
        if (isNaN(expiry) || Date.now() > expiry) return false;
        if (u !== CONFIG.AUTH_USER) return false;
        return true;
    } catch (err) { return false; }
};

const isIpLocked = (ip) => {
    const record = loginAttempts.get(ip);
    if (!record) return false;
    if (record.lockUntil === 0) return false;
    if (Date.now() > record.lockUntil) { loginAttempts.delete(ip); return false; }
    return true;
};

const constantTimeEqual = (left, right) => {
    const leftHash = crypto.createHash('sha256').update(String(left ?? '')).digest();
    const rightHash = crypto.createHash('sha256').update(String(right ?? '')).digest();
    return crypto.timingSafeEqual(leftHash, rightHash);
};

const getClientIp = (event, headers) => {
    const platformIp = event.requestContext?.http?.sourceIp;
    if (isValidIp(platformIp)) return platformIp;

    // Only trust proxy headers when the deployment says every request reaches
    // this function through its own reverse proxy.
    if (!TRUST_PROXY_HEADERS) return 'unknown';

    const realIp = String(headers['x-real-ip'] || '').trim();
    if (isValidIp(realIp)) return realIp;

    const forwarded = String(headers['x-forwarded-for'] || '')
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean);
    for (let i = forwarded.length - 1; i >= 0; i--) {
        if (isValidIp(forwarded[i])) return forwarded[i];
    }
    return 'unknown';
};

const cleanupChallengeIssues = (now) => {
    for (const [client, record] of challengeIssues) {
        if (now - record.windowStart > CONFIG.SECURITY.CHALLENGE_ISSUE_WINDOW_MS) {
            challengeIssues.delete(client);
        }
    }
};

const allowChallengeIssue = (client) => {
    const now = Date.now();
    let record = challengeIssues.get(client);
    if (!record || now - record.windowStart >= CONFIG.SECURITY.CHALLENGE_ISSUE_WINDOW_MS) {
        record = { count: 0, windowStart: now };
        challengeIssues.set(client, record);
    }
    if (record.count >= CONFIG.SECURITY.MAX_CHALLENGE_ISSUES_PER_WINDOW) return false;
    record.count += 1;

    if (challengeIssues.size > CONFIG.SECURITY.MAX_TRACKED_CLIENTS) {
        cleanupChallengeIssues(now);
        while (challengeIssues.size > CONFIG.SECURITY.MAX_TRACKED_CLIENTS) {
            challengeIssues.delete(challengeIssues.keys().next().value);
        }
    }
    return true;
};

const recordLoginAttempt = (ip, success) => {
    if (success) { loginAttempts.delete(ip); return; }
    const now = Date.now();
    const record = loginAttempts.get(ip);
    if (!record) {
        loginAttempts.set(ip, { count: 1, lockUntil: 0, lastAccess: now });
    } else {
        if (now < record.lockUntil) return;
        record.count += 1;
        record.lastAccess = now;
    }
    const after = loginAttempts.get(ip);
    if (after.count >= CONFIG.SECURITY.MAX_LOGIN_ATTEMPTS) {
        after.lockUntil = now + CONFIG.SECURITY.LOCK_DURATION_MS;
        after.lastAccess = now;
        console.warn(`🔒 IP ${ip} locked.`);
    }
};

// 仅用于向客户端提示重试时间，不在服务端 sleep 占用执行资源。
const getRetryAfterMs = (failCount) =>
    Math.min(
        CONFIG.SECURITY.BACKOFF_BASE_MS * (CONFIG.SECURITY.BACKOFF_EXP ** failCount),
        CONFIG.SECURITY.BACKOFF_CAP_MS
    );

// ──────────── 🆕 PoW 工作量证明 ────────────
const powChallenges = new Map();
const issueChallenge = () => {
    const now = Date.now();

    if (powChallenges.size >= CONFIG.SECURITY.MAX_POW_CHALLENGES) {
        for (const [k, ts] of powChallenges) {
            if (now - ts <= CONFIG.SECURITY.POW_TTL_MS) break;
            powChallenges.delete(k);
        }
        while (powChallenges.size >= CONFIG.SECURITY.MAX_POW_CHALLENGES) {
            powChallenges.delete(powChallenges.keys().next().value);
        }
    }

    const c = crypto.randomBytes(16).toString('hex');
    powChallenges.set(c, now);
    return c;
};
const verifyPoW = (challenge, nonce) => {
    if (typeof challenge !== 'string' || !Number.isSafeInteger(nonce) || nonce < 0) return false;
    const ts = powChallenges.get(challenge);
    if (!ts) return false;
    powChallenges.delete(challenge);            // 一次性，防重放
    if (Date.now() - ts > CONFIG.SECURITY.POW_TTL_MS) return false;
    const h = crypto.createHash('sha256').update(challenge + String(nonce)).digest('hex');
    return h.startsWith('0'.repeat(CONFIG.SECURITY.POW_DIFFICULTY));
};

// ──────────── 🆕 上传配额（per-token 每日限额，防滥用/塞满 OSS）────────────
const uploadQuota = new Map();          // jti → { count, date }
const MAX_TRACKED_TOKENS = 1000;
const checkUploadQuota = (jti) => {
    if (typeof jti !== 'string' || !/^[0-9a-f]{16}$/.test(jti)) return false;
    const today = new Date().toISOString().slice(0, 10);
    const rec = uploadQuota.get(jti);
    if (!rec || rec.date !== today) {
        uploadQuota.set(jti, { count: 1, date: today });
        // 惰性清理过期条目（FC 无可靠 setInterval）
        if (uploadQuota.size >= MAX_TRACKED_TOKENS) {
            for (const [k, v] of uploadQuota) {
                if (v.date !== today) uploadQuota.delete(k);
            }
            while (uploadQuota.size >= MAX_TRACKED_TOKENS) {
                uploadQuota.delete(uploadQuota.keys().next().value);
            }
        }
        return true;
    }
    if (rec.count >= CONFIG.SECURITY.UPLOAD_DAILY_LIMIT) return false;
    rec.count += 1;
    return true;
};

// 🛡 Origin 校验 — 优先使用环境变量；未配置时用占位兜底，部署时务必设 ALLOWED_ORIGINS
const ALLOWED_HOSTS = process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',').map(s => s.trim()).filter(Boolean)
    : ['example.com'];

const isValidOrigin = (origin) => {
    if (!origin) return true;
    try {
        const url = new URL(origin);
        const h = url.hostname;
        return ALLOWED_HOSTS.some(domain => h === domain || h.endsWith('.' + domain));
    } catch (e) { return false; }
};

// ================= FC 入口 =================
exports.handler = async function (event, context) {
    // 解析 event
    let parsedEvent;
    if (typeof event === 'object' && !Buffer.isBuffer(event)) {
        parsedEvent = event;
    } else {
        try { parsedEvent = JSON.parse(event.toString()); } catch(e) { parsedEvent = {}; }
    }

    const path = parsedEvent.rawPath || parsedEvent.path || parsedEvent.pathName || '/';
    const headers = parsedEvent.headers || {};

    // 规范化 headers 为小写
    const hdrs = Object.create(null);
    for (const k in headers) hdrs[k.toLowerCase()] = headers[k];

    // 推断 method — FC 3.0 HTTP 触发器把 method 放在 requestContext.http.method
    const rc = parsedEvent.requestContext || {};
    const method = (((rc.http && rc.http.method) || parsedEvent.httpMethod || 'GET') + '').toUpperCase();
    const clientIp = getClientIp(parsedEvent, hdrs);

    // 🛡 CORS：默认由 FC 控制台「允许跨域」处理，此处不重复设置。
    // 若改用代码级 CORS，取消下面注释块即可 —— corsHeaders 已在下方声明，
    // 注释块内只做**赋值**，不会与外层重复声明（重复 const 会 SyntaxError 导致函数起不来）。
    let corsHeaders = {};
    /*
    const origin = String(hdrs['origin'] || '');
    if (origin && !isValidOrigin(origin)) {
        return { statusCode: 403, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ success: false, message: 'Forbidden Origin' }), isBase64Encoded: false };
    }
    corsHeaders = {
        'access-control-allow-origin': origin || '*',
        'access-control-allow-methods': 'POST, GET, OPTIONS',
        'access-control-allow-headers': 'Content-Type, Authorization',
        'vary': 'Origin'
    };
    */

    if (method === 'OPTIONS') {
        return { statusCode: 204, headers: corsHeaders, body: '', isBase64Encoded: false };
    }

    // 🛡 body 惰性解码：先用未解码长度粗判，鉴权通过后才真正分配 Buffer。
    // 一开始就 Buffer.from 会让未认证的大 body 先吃掉几十 MB（FC 规格仅 128 MB）。
    const rawBody = parsedEvent.body || '';
    const approxBytes = parsedEvent.isBase64Encoded
        ? Math.floor(String(rawBody).length * 3 / 4)
        : Buffer.byteLength(String(rawBody));

    let _bodyBuf = null;
    // encoding 仅对「未 base64 编码」的分支生效：
    //   - /login 传 utf8（JSON 文本，中文必须按 utf8 还原）
    //   - /upload 传 binary（图片字节流，按 utf8 解码会损坏高位字节 → 魔数校验必失败）
    //   - base64 分支与 encoding 无关，始终按 base64 解
    const decodeBody = (encoding) => {
        if (_bodyBuf === null) {
            _bodyBuf = parsedEvent.isBase64Encoded
                ? Buffer.from(String(rawBody), 'base64')
                : Buffer.from(String(rawBody), encoding || 'utf8');
        }
        return _bodyBuf;
    };

    // 🛡 全局兜底：未解码长度已超上限直接拒（防伪造 Content-Length 绕过，且不分配 Buffer）
    if (approxBytes > CONFIG.SECURITY.MAX_FILE_SIZE) {
        return { statusCode: 413, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ success: false, message: 'File too large' }), isBase64Encoded: false };
    }

    // 构造 res
    let statusCode = 200;
    let responseHeaders = {};
    let responseBody = '';

    const sendJson = (code, data) => {
        statusCode = code;
        responseHeaders = {
            ...corsHeaders,
            'content-type': 'application/json',
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
            'strict-transport-security': 'max-age=31536000; includeSubDomains'
        };
        responseBody = JSON.stringify(data);
    };

    // --- /verify ---
    if (path === '/verify') {
        const auth = hdrs['authorization'];
        const token = auth && auth.startsWith('Bearer ') ? auth.slice(7) : null;
        const isValid = checkToken(token);
        sendJson(isValid ? 200 : 401, { success: isValid });
        return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
    }

    // --- /challenge (🆕 PoW 发题) ---
    if (path === '/challenge') {
        if (method !== 'GET') {
            sendJson(405, { success: false, message: 'Method Not Allowed' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }
        if (!allowChallengeIssue(clientIp)) {
            sendJson(429, { success: false, message: 'Too many challenge requests. Try again later.' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }
        sendJson(200, {
            success: true,
            challenge: issueChallenge(),
            difficulty: CONFIG.SECURITY.POW_DIFFICULTY
        });
        return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
    }

    // --- /login ---
    if (path === '/login') {
        if (method !== 'POST') {
            sendJson(405, { success: false, message: 'Method Not Allowed' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }
        const ip = clientIp;
        cleanupLoginAttempts(Date.now());
        if (isIpLocked(ip)) {
            sendJson(429, { success: false, message: 'Too many attempts. Try again later.' });
            responseHeaders['retry-after'] = String(Math.ceil(CONFIG.SECURITY.LOCK_DURATION_MS / 1000));
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }
        // 4KB 限制必须在 JSON.parse 之前，且用未解码长度先判（不为超大垃圾请求分配 Buffer）
        if (approxBytes > CONFIG.SECURITY.MAX_LOGIN_BODY_SIZE) {
            return { statusCode: 413, headers: { ...corsHeaders, 'content-type': 'application/json', 'cache-control': 'no-store' }, body: JSON.stringify({ success: false, message: 'Request too large' }), isBase64Encoded: false };
        }
        const bodyBuf = decodeBody();
        if (bodyBuf.length > CONFIG.SECURITY.MAX_LOGIN_BODY_SIZE) {
            return { statusCode: 413, headers: { ...corsHeaders, 'content-type': 'application/json', 'cache-control': 'no-store' }, body: JSON.stringify({ success: false, message: 'Request too large' }), isBase64Encoded: false };
        }
        try {
            const { user, pass, challenge, nonce } = JSON.parse(bodyBuf.toString());

            // FC 多实例不共享内存，因此每次登录都要求 PoW。
            if (!verifyPoW(challenge, nonce)) {
                if (!allowChallengeIssue(ip)) {
                    sendJson(429, { success: false, message: 'Too many challenge requests. Try again later.' });
                    return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
                }
                sendJson(401, {
                    success: false,
                    message: 'PoW required',
                    challenge: issueChallenge(),
                    difficulty: CONFIG.SECURITY.POW_DIFFICULTY
                });
                return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
            }
            const userMatches = constantTimeEqual(user, CONFIG.AUTH_USER);
            const passMatches = constantTimeEqual(pass, CONFIG.AUTH_PASS);
            if (userMatches && passMatches) {
                recordLoginAttempt(ip, true);
                sendJson(200, { success: true, token: genToken() });
            } else {
                recordLoginAttempt(ip, false);
                const failCount = loginAttempts.get(ip)?.count || 1;
                if (failCount >= CONFIG.SECURITY.MAX_LOGIN_ATTEMPTS) {
                    sendJson(429, { success: false, message: 'Too many attempts. Try again later.' });
                    responseHeaders['retry-after'] = String(Math.ceil(CONFIG.SECURITY.LOCK_DURATION_MS / 1000));
                    return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
                }
                if (!allowChallengeIssue(ip)) {
                    sendJson(429, { success: false, message: 'Too many challenge requests. Try again later.' });
                    responseHeaders['retry-after'] = String(Math.ceil(getRetryAfterMs(failCount) / 1000));
                    return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
                }
                sendJson(401, {
                    success: false,
                    message: 'Invalid credentials',
                    challenge: issueChallenge(),
                    difficulty: CONFIG.SECURITY.POW_DIFFICULTY
                });
            }
        } catch(e) {
            sendJson(400, { success: false, message: 'Invalid JSON' });
        }
        return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
    }

    // --- /upload ---
    if (path === '/upload') {
        if (method !== 'POST') {
            sendJson(405, { success: false, message: 'Method Not Allowed' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }
        const auth = hdrs['authorization'];
        const token = auth && String(auth).startsWith('Bearer ') ? String(auth).slice(7) : null;
        // 先鉴权，通过后才解码 body —— 未认证的大 body 不该分配 Buffer
        if (!checkToken(token)) {
            sendJson(401, { success: false, message: 'Unauthorized' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }

        const contentType = String(hdrs['content-type'] || '').split(';')[0].trim().toLowerCase();
        if (!ALLOWED_MIME_TYPES.has(contentType)) {
            sendJson(400, { success: false, message: 'File type not allowed.' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }

        const cl = parseInt(hdrs['content-length'] || '0', 10);
        if (cl > CONFIG.SECURITY.MAX_FILE_SIZE) {
            sendJson(413, { success: false, message: 'File too large' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }

        const bodyBuf = decodeBody('binary');
        if (bodyBuf.length > CONFIG.SECURITY.MAX_FILE_SIZE) {
            sendJson(413, { success: false, message: 'File too large' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }

        const mime = detectFileType(bodyBuf);
        if (!mime) {
            sendJson(400, { success: false, message: 'Invalid file content' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }

        // 只统计通过基础校验的上传请求，避免无效请求提前耗尽额度。
        const tokenJti = String(token).split('.')[2];
        if (!checkUploadQuota(tokenJti)) {
            sendJson(429, { success: false, message: 'Upload quota exceeded. Try again tomorrow.' });
            return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
        }

        const ext = EXT_MAP[mime] || '.bin';
        const randomName = crypto.randomBytes(3).toString('hex');
        // 路径格式：m/YY{月字母}DD/随机名 —— a=1月…l=12月（例：26j07 = 2026年10月7日）
        // 用北京时间(+8)取日期，避免FC默认UTC导致凌晨上传落到前一天
        const d = new Date(Date.now() + 8 * 3600 * 1000);
        const yy = String(d.getUTCFullYear()).slice(2);
        const mon = 'abcdefghijkl'[d.getUTCMonth()];
        const dd = String(d.getUTCDate()).padStart(2, '0');
        const key = `m/${yy}${mon}${dd}/${randomName}${ext}`;

        const cleanBuf = stripMetadata(bodyBuf, mime);

        try {
            const stream = new PassThrough();
            stream.end(cleanBuf);
            await ossClient.put(key, stream, {
                headers: { 'Content-Type': mime, 'Cache-Control': 'max-age=2592000' }
            });
            const customUrl = `${CONFIG.CDN_DOMAIN}/${key}`;
            sendJson(200, { success: true, markdown: `![image](${customUrl})`, direct: customUrl });
        } catch (err) {
            console.error('Upload error:', err.stack);
            sendJson(500, { success: false, message: 'Upload failed' });
        }
        return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
    }

    sendJson(404, { success: false, message: 'Not Found' });
    return { statusCode, headers: responseHeaders, body: responseBody, isBase64Encoded: false };
};

if (process.env.NODE_ENV === 'test') {
    exports.__test = {
        CONFIG,
        allowChallengeIssue,
        challengeIssues,
        constantTimeEqual,
        genToken,
        getClientIp,
        issueChallenge,
        loginAttempts,
        normalizeCdnDomain,
        powChallenges,
        readJpegOrientation,
        stripMetadata,
        uploadQuota,
        verifyPoW
    };
}
