// osint-backend.js
require('dotenv').config();
const express = require('express');
const fetch = require('node-fetch'); // node 18+ fetch varsa gerek yok
const app = express();
app.use(express.json());

// Basit CORS / static izinleri (demo)
app.use((req,res,next)=>{ res.setHeader('Access-Control-Allow-Origin','*'); res.setHeader('Access-Control-Allow-Methods','GET,POST'); res.setHeader('Access-Control-Allow-Headers','Content-Type'); next(); });

// 1) Have I Been Pwned - Breach check (example)
app.post('/api/hibp', async (req,res)=>{
  try{
    const { email } = req.body;
    if(!email) return res.status(400).send('email required');
    // HIBP: some endpoints need API key. For demo, use "breachedaccount" public endpoint (rate-limited).
    // NOTE: In production you MUST add API key handling and respect rate limits: https://haveibeenpwned.com/API/v3
    const hibpKey = process.env.HIBP_KEY || '';
    const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
    const headers = { 'User-Agent':'CyberOSINTLab-Demo' };
    if(hibpKey) headers['hibp-api-key'] = hibpKey;
    const r = await fetch(url, { headers });
    if(r.status === 404) return res.send('No breaches found for this account.');
    if(!r.ok) return res.status(r.status).send(await r.text());
    const data = await r.json();
    return res.send(JSON.stringify(data, null, 2));
  }catch(e){ console.error(e); res.status(500).send(e.message); }
});

// 2) Shodan search / host (example)
// Requires SHODAN_API_KEY
app.get('/api/shodan', async (req,res)=>{
  try{
    const q = req.query.q;
    if(!q) return res.status(400).send('q required');
    const key = process.env.SHODAN_KEY;
    if(!key) return res.status(400).send('SHODAN_KEY not configured on server');
    // If q is an IP, use host endpoint; otherwise use search
    const isIP = /^[0-9.]+$/.test(q);
    const url = isIP
      ? `https://api.shodan.io/shodan/host/${q}?key=${key}`
      : `https://api.shodan.io/shodan/host/search?key=${key}&query=${encodeURIComponent(q)}`;
    const r = await fetch(url);
    if(!r.ok) return res.status(r.status).send(await r.text());
    const data = await r.json();
    return res.send(JSON.stringify(data, null, 2));
  }catch(e){ console.error(e); res.status(500).send(e.message); }
});

// 3) VirusTotal (example) - requires VT API key
app.post('/api/virustotal', async (req,res)=>{
  try{
    const { q } = req.body;
    if(!q) return res.status(400).send('q required');
    const key = process.env.VT_KEY;
    if(!key) return res.status(400).send('VT_KEY not configured');
    // For simplicity, check URL analysis endpoint (this varies by VT version); this is a conceptual example:
    // POST https://www.virustotal.com/api/v3/urls  { url: q }  then GET /api/v3/analyses/:id
    const create = await fetch('https://www.virustotal.com/api/v3/urls', {
      method:'POST', headers:{ 'x-apikey':key, 'Content-Type':'application/x-www-form-urlencoded'}, body:`url=${encodeURIComponent(q)}`
    });
    if(!create.ok) return res.status(create.status).send(await create.text());
    const created = await create.json();
    const analysisId = created.data.id;
    // fetch analysis
    const analyse = await fetch(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, { headers:{ 'x-apikey':key } });
    const analysis = await analyse.json();
    return res.send(JSON.stringify(analysis, null, 2));
  }catch(e){ console.error(e); res.status(500).send(e.message); }
});

// 4) Whois/RDAP (example using rdap.org - public)
app.get('/api/whois', async (req,res)=>{
  try{
    const q = req.query.q;
    if(!q) return res.status(400).send('q required');
    // Use RDAP lookup (simpler than scraping whois)
    const r = await fetch(`https://rdap.org/domain/${encodeURIComponent(q)}`);
    if(!r.ok) return res.status(r.status).send(await r.text());
    const data = await r.json();
    res.send(JSON.stringify(data, null, 2));
  }catch(e){ console.error(e); res.status(500).send(e.message); }
});

// Placeholder endpoints for social / darkweb (implement with legal 3rd party APIs)
app.post('/api/social', async (req,res)=>{ res.send('Social search backend not implemented. Integrate Twitter/X or Mastodon API server-side.'); });
app.post('/api/darkweb', async (req,res)=>{ res.send('Darkweb/paste monitor backend not implemented. Use licensed providers (e.g., IntelX) or pastebin scraping with permission.'); });

const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=>console.log('OSINT backend running on', PORT));
