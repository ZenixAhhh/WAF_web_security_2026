// app/src/routes/xss.js
// Javascript / Node.js 20 / Express / CWE-79 Reflected XSS

const express = require('express');
const router = express.Router();

router.get('/search', async (req, res) => {
  const query = req.query.q || '';

  // VULNERABLE: Direct reflection of parameter q into HTML DOM without escaping (CWE-79)
  const htmlResponse = `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <title>Search Results</title>
    </head>
    <body>
      <h1>Search results for: ${query}</h1>
      <p>No matching articles were found.</p>
    </body>
    </html>
  `;

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  return res.status(200).send(htmlResponse);
});

module.exports = router;
