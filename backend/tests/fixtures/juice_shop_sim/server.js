// Simulated Juice Shop-style Express app
// Known vulnerabilities: XSS, SQLi, NoSQL injection, JWT bypass, SSRF

const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const SECRET = 'super_secret_jwt_key_12345';  // CWE-798: Hardcoded secret

// CWE-89: SQL Injection via string concatenation
app.get('/api/products', (req, res) => {
    const search = req.query.q || '';
    // VULNERABLE: direct string interpolation in query
    const query = `SELECT * FROM products WHERE name LIKE '%${search}%'`;
    db.all(query, (err, rows) => {
        res.json(rows || []);
    });
});

// CWE-79: Stored XSS in reviews
app.post('/api/reviews', (req, res) => {
    const { product_id, review_text, rating } = req.body;
    // VULNERABLE: no sanitization on review_text
    db.run(
        'INSERT INTO reviews (product_id, text, rating) VALUES (?, ?, ?)',
        [product_id, review_text, rating]
    );
    res.json({ success: true });
});

// CWE-287: JWT algorithm confusion
app.get('/api/admin', (req, res) => {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'No token' });

    try {
        // VULNERABLE: accepts algorithm "none"
        const decoded = jwt.verify(token, SECRET, { algorithms: ['HS256', 'none'] });
        if (decoded.role === 'admin') {
            return res.json({ users: 'all_user_data_here' });
        }
        res.status(403).json({ error: 'Not admin' });
    } catch (e) {
        res.status(401).json({ error: 'Invalid token' });
    }
});

// CWE-918: SSRF via URL parameter
app.get('/api/preview', (req, res) => {
    const url = req.query.url;
    // VULNERABLE: fetches arbitrary URLs including internal services
    fetch(url)
        .then(r => r.text())
        .then(html => res.send(html))
        .catch(err => res.status(500).json({ error: err.message }));
});

// CWE-943: NoSQL Injection
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    // VULNERABLE: passes raw objects to MongoDB query
    db.collection('users').findOne(
        { username: username, password: password },
        (err, user) => {
            if (user) {
                const token = jwt.sign(
                    { id: user._id, role: user.role },
                    SECRET,
                    { expiresIn: '1h' }
                );
                res.json({ token });
            } else {
                res.status(401).json({ error: 'Invalid credentials' });
            }
        }
    );
});

// CWE-22: Path traversal in file serve
app.get('/api/files/:filename', (req, res) => {
    const filename = req.params.filename;
    // VULNERABLE: no path validation
    res.sendFile('/uploads/' + filename);
});

// CWE-352: Missing CSRF protection on state-changing endpoints
app.post('/api/transfer', (req, res) => {
    const { to, amount } = req.body;
    // VULNERABLE: no CSRF token validation
    // Transfers funds without verifying request origin
    res.json({ success: true, transferred: amount });
});

app.listen(3000, () => console.log('Juice Shop listening on port 3000'));
