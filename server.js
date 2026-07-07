'use strict';

const path = require('node:path');
const express = require('express');

const analyzeRouter = require('./src/routes/analyze');
const tracerouteRouter = require('./src/routes/traceroute');
const footprintRouter = require('./src/routes/footprint');
const notesRouter = require('./src/routes/notes');
const typosquatRouter = require('./src/routes/typosquat');
const sslLabsRouter = require('./src/routes/ssllabs');
const screenshotRouter = require('./src/routes/screenshot');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public'), { etag: false, lastModified: false, cacheControl: false }));

app.use('/api', analyzeRouter);
app.use('/api', tracerouteRouter);
app.use('/api', footprintRouter);
app.use('/api', notesRouter);
app.use('/api', typosquatRouter);
app.use('/api', sslLabsRouter);
app.use('/api', screenshotRouter);

app.get('/health', (req, res) => res.json({ ok: true }));

app.listen(PORT, () => {
  console.log(`Bogie is on the case at http://localhost:${PORT}`);
});
