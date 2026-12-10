// Storage layer. With MONGODB_URI set, data lives in MongoDB; otherwise in data.json (handy for quick tests).
// The app reads from an in-memory copy (fast, synchronous) and writes every change through to the database.
const fs = require('fs'), path = require('path');
const FILE = path.join(__dirname, 'data.json');
let cache = null, mongo = null, col = null, stored = {}, timer = null;

async function init() {
  const seed = () => fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE)) : require('./seed.js'); // old data.json is imported once
  if (!process.env.MONGODB_URI) { cache = seed(); if (!fs.existsSync(FILE)) fs.writeFileSync(FILE, JSON.stringify(cache, null, 2)); console.log('Storage: data.json (set MONGODB_URI to use MongoDB)'); return; }
  const { MongoClient } = require('mongodb');
  mongo = new MongoClient(process.env.MONGODB_URI); await mongo.connect();
  col = mongo.db(process.env.MONGODB_DB || 'jiituu').collection('store');
  const docs = await col.find().toArray();
  cache = docs.length ? Object.fromEntries(docs.map(x => [x._id, x.value])) : seed();
  docs.forEach(x => stored[x._id] = JSON.stringify(x.value));
  if (!docs.length) await flush();
  console.log('Storage: MongoDB connected');
}
const load = () => JSON.parse(JSON.stringify(cache));          // callers get a private copy, as before
const save = d => { cache = d; if (!col) return fs.writeFileSync(FILE, JSON.stringify(d, null, 2));
  clearTimeout(timer); timer = setTimeout(() => flush().catch(e => console.error('MongoDB write failed:', e.message)), 200); };
async function flush() { // write only the collections that changed
  const ops = Object.entries(cache).filter(([k, v]) => stored[k] !== JSON.stringify(v)).map(([k, v]) => { stored[k] = JSON.stringify(v);
    return { replaceOne: { filter: { _id: k }, replacement: { _id: k, value: v }, upsert: true } }; });
  if (ops.length) await col.bulkWrite(ops);
}
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, async () => { try { if (col) { clearTimeout(timer); await flush(); await mongo.close(); } } finally { process.exit(0); } });
module.exports = { init, load, save };
