try { require('dotenv').config(); } catch {} // reads .env if present
require('./db').init().then(() => require('./server')).catch(e => { console.error('Could not start:', e.message); process.exit(1); });
