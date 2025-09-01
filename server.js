import express from 'express';
import mysql from 'mysql2/promise';
import bcrypt from 'bcryptjs';
import session from 'express-session';
import bodyParser from 'body-parser';
import path from 'path';
import multer from 'multer';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

// Body parser
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

// Serve assets
app.use('/assets', express.static(path.join(__dirname, 'src-modern/assets')));

// Session setup
app.use(session({
    secret: 'your-secret-key',
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }
}));

// MySQL connection
const db = await mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'sms_panel'
});
console.log("Connected to MySQL database!");

// configure multer storage
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, 'uploads/'); // make sure 'uploads' folder exists
  },
  filename: function (req, file, cb) {
    const ext = path.extname(file.originalname);
    cb(null, file.fieldname + '-' + Date.now() + ext);
  }
});

export const upload = multer({ storage: storage });

// Prevent logged-in users from accessing login
function preventLoginForAuthenticated(req, res, next) {
    if (req.session.admin) return res.redirect('/dashboard.html');
    next();
}

// Protect routes
function authMiddleware(req, res, next) {
    if (!req.session.admin) return res.redirect('/index.html');
    next();
}

// Login page
app.get('/index.html', preventLoginForAuthenticated, (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.sendFile(path.join(__dirname, 'src-modern', 'index.html'));
});

// Login POST
app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [results] = await db.query("SELECT * FROM admins WHERE username = ?", [username]);
        if (results.length === 0) return res.redirect('/index.html?error=1');

        const admin = results[0];
        const match = await bcrypt.compare(password, admin.password);
        if (match) {
            req.session.admin = { id: admin.id, username: admin.username };
            res.redirect('/dashboard.html');
        } else {
            res.redirect('/index.html?error=1');
        }
    } catch(err) {
        console.error(err);
        res.status(500).send("Database error");
    }
});

// Dashboard page
app.get('/dashboard.html', authMiddleware, (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.sendFile(path.join(__dirname, 'src-modern', 'dashboard.html'));
});

// Logout
app.get('/logout', (req, res) => {
    req.session.destroy(() => res.redirect('/index.html'));
});

// ===== DASHBOARD API =====
app.get('/api/dashboard-stats', authMiddleware, async (req, res) => {
    try {
        const [credits] = await db.query("SELECT COALESCE(SUM(credits),0) AS total_credits FROM users");
        const [today] = await db.query("SELECT COALESCE(COUNT(*),0) AS sent_today FROM sms_logs WHERE DATE(created_at)=CURDATE()");
        const [month] = await db.query("SELECT COALESCE(COUNT(*),0) AS sent_month FROM sms_logs WHERE MONTH(created_at)=MONTH(CURDATE()) AND YEAR(created_at)=YEAR(CURDATE())");

        res.json({
            totalCredits: credits[0].total_credits,
            sentToday: today[0].sent_today,
            sentMonth: month[0].sent_month
        });
    } catch(err) {
        console.error(err);
        res.status(500).json({ error: "Failed to fetch stats" });
    }
});

// Quick Send SMS API
app.post('/api/quick-send-sms', authMiddleware, async (req, res) => {
    const { phoneNumber, message } = req.body;
    const userId = req.session.admin.id; // logged-in admin

    if(!phoneNumber || !message){
        return res.json({ success: false, error: "Phone number and message are required" });
    }

    try {
        // get current credits
        const [admin] = await db.query("SELECT credits FROM users WHERE id = ?", [userId]);
        if(admin[0].credits < 1){
            return res.json({ success: false, error: "Not enough credits" });
        }

        // simulate sending SMS
        console.log(`Simulating SMS to ${phoneNumber}: ${message}`);

        // deduct credit
        await db.query("UPDATE users SET credits = credits - 1 WHERE id = ?", [userId]);

        // log the SMS
        await db.query("INSERT INTO sms_logs (user_id, phone_number, message, status) VALUES (?, ?, ?, ?)",
            [userId, phoneNumber, message, 'sent']);

        res.json({ success: true });
    } catch(err){
        console.error(err);
        res.json({ success: false, error: "Failed to process request" });
    }
});

// 1. Get all users
app.get('/api/users', authMiddleware, async (req, res) => {
    try {
        const [users] = await db.query("SELECT id, name, email, credits, status, created_at FROM users");
        res.json({ success: true, users });
    } catch(err) {
        console.error(err);
        res.json({ success: false, error: "Failed to fetch users" });
    }
});

// 2. Add a new user
app.post('/api/users', authMiddleware, async (req, res) => {
    const { name, email, password } = req.body;
    if(!name || !email || !password) return res.json({ success: false, error: "All fields required" });

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await db.query("INSERT INTO users (name, email, password) VALUES (?, ?, ?)", [name, email, hashedPassword]);
        res.json({ success: true });
    } catch(err) {
        console.error(err);
        res.json({ success: false, error: "Failed to add user" });
    }
});

// 3. Edit user
app.put('/api/users/:id', authMiddleware, async (req, res) => {
    const { id } = req.params;
    const { name, email, credits, status } = req.body;
    try {
        await db.query("UPDATE users SET name=?, email=?, credits=?, status=? WHERE id=?", [name, email, credits, status, id]);
        res.json({ success: true });
    } catch(err) {
        console.error(err);
        res.json({ success: false, error: "Failed to update user" });
    }
});

// 4. Delete user
app.delete('/api/users/:id', authMiddleware, async (req, res) => {
    const { id } = req.params;
    try {
        await db.query("DELETE FROM users WHERE id=?", [id]);
        res.json({ success: true });
    } catch(err) {
        console.error(err);
        res.json({ success: false, error: "Failed to delete user" });
    }
});

// 5. Assign credits
app.post('/api/users/:id/assign-credits', authMiddleware, async (req, res) => {
    const { id } = req.params;
    const { credits } = req.body;
    try {
        await db.query("UPDATE users SET credits = credits + ? WHERE id = ?", [credits, id]);
        res.json({ success: true });
    } catch(err) {
        console.error(err);
        res.json({ success: false, error: "Failed to assign credits" });
    }
});

// 6. Activate/Deactivate user
app.post('/api/users/:id/status', authMiddleware, async (req, res) => {
    const { id } = req.params;
    const { status } = req.body; // 'active' or 'inactive'
    try {
        await db.query("UPDATE users SET status=? WHERE id=?", [status, id]);
        res.json({ success: true });
    } catch(err) {
        console.error(err);
        res.json({ success: false, error: "Failed to change status" });
    }
});

// ===== USER STATS API =====
app.get('/api/user-stats', authMiddleware, async (req, res) => {
    try {
        // Total users
        const [total] = await db.query("SELECT COUNT(*) AS total FROM users");

        // Active users
        const [active] = await db.query("SELECT COUNT(*) AS active FROM users WHERE status='active'");

        // New users this month
        const [newThisMonth] = await db.query(`
            SELECT COUNT(*) AS newThisMonth 
            FROM users 
            WHERE MONTH(created_at)=MONTH(CURDATE()) AND YEAR(created_at)=YEAR(CURDATE())
        `);

        // Active rate
        const activePercentage = total[0].total > 0 ? (active[0].active / total[0].total) * 100 : 0;

        res.json({
            success: true,
            stats: {
                total: total[0].total,
                active: active[0].active,
                newThisMonth: newThisMonth[0].newThisMonth,
                activePercentage
            }
        });
    } catch (err) {
        console.error(err);
        res.json({ success: false, error: "Failed to fetch user stats" });
    }
});

// ===== SMS CAMPAIGN API =====

// 1. Create campaign (with manual numbers or CSV)
app.post('/api/campaigns', authMiddleware, upload.single('contactsFile'), async (req, res) => {
    try {
        const { name, message, contacts, scheduleTime } = req.body;
        const adminId = req.session.admin.id;

        // insert campaign
        const [result] = await db.query(
            "INSERT INTO campaigns (name, message, admin_id, schedule_time, status) VALUES (?, ?, ?, ?, ?)",
            [name, message, adminId, scheduleTime || null, 'scheduled']
        );

        const campaignId = result.insertId;
        let numbers = [];

        if (contacts) {
            numbers = contacts.split(',').map(num => num.trim());
        }

        if (req.file) {
            // parse CSV file
            const filePath = path.join(__dirname, req.file.path);
            const csvData = [];
            fs.createReadStream(filePath)
                .pipe(csvParser())
                .on('data', (row) => {
                    if (row.phone) csvData.push(row.phone);
                })
                .on('end', async () => {
                    numbers.push(...csvData);
                    // Save campaign contacts
                    for (const num of numbers) {
                        await db.query("INSERT INTO campaign_contacts (campaign_id, phone_number, status) VALUES (?, ?, ?)", [campaignId, num, 'pending']);
                    }
                    fs.unlinkSync(filePath); // delete temp file
                });
        } else {
            // Save campaign contacts directly
            for (const num of numbers) {
                await db.query("INSERT INTO campaign_contacts (campaign_id, phone_number, status) VALUES (?, ?, ?)", [campaignId, num, 'pending']);
            }
        }

        res.json({ success: true, campaignId });
    } catch (err) {
        console.error(err);
        res.json({ success: false, error: "Failed to create campaign" });
    }
});

// 2. Send/Schedule campaign
app.post('/api/campaigns/:id/send', authMiddleware, async (req, res) => {
    try {
        const { id } = req.params;
        const [campaign] = await db.query("SELECT * FROM campaigns WHERE id=?", [id]);

        if (campaign.length === 0) return res.json({ success: false, error: "Campaign not found" });

        const [contacts] = await db.query("SELECT * FROM campaign_contacts WHERE campaign_id=?", [id]);

        // simulate sending SMS
        for (const contact of contacts) {
            console.log(`Sending SMS to ${contact.phone_number}: ${campaign[0].message}`);
            await db.query("UPDATE campaign_contacts SET status=? WHERE id=?", ['sent', contact.id]);
            await db.query("INSERT INTO sms_logs (user_id, phone_number, message, status) VALUES (?, ?, ?, ?)", [campaign[0].admin_id, contact.phone_number, campaign[0].message, 'sent']);
        }

        await db.query("UPDATE campaigns SET status=? WHERE id=?", ['completed', id]);

        res.json({ success: true, message: "Campaign executed successfully" });
    } catch (err) {
        console.error(err);
        res.json({ success: false, error: "Failed to send campaign" });
    }
});

// 3. Campaign report
app.get('/api/campaigns/:id/report', authMiddleware, async (req, res) => {
    try {
        const { id } = req.params;
        const [contacts] = await db.query("SELECT phone_number, status FROM campaign_contacts WHERE campaign_id=?", [id]);
        res.json({ success: true, report: contacts });
    } catch (err) {
        console.error(err);
        res.json({ success: false, error: "Failed to fetch report" });
    }
});

app.get("/reports", async (req, res) => {
    try {
        const [rows] = await db.query("SELECT campaign_id, phone_number, message, status, created_at FROM sms_reports ORDER BY created_at DESC");
        res.json(rows); // this must return an array of objects
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Error fetching reports" });
    }
});



app.listen(5000, () => console.log("Server running on http://localhost:5000"));
