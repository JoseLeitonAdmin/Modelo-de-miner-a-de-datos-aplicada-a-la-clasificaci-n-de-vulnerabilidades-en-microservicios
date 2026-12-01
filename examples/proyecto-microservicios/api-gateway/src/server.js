const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const axios = require('axios');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.use(express.json({ limit: '500mb' }));
app.use(morgan('combined'));

app.use('/api/users', createProxyMiddleware({ target: process.env.USERS_URL, changeOrigin: true }));
app.use('/api/products', createProxyMiddleware({ target: process.env.PRODUCTS_URL, changeOrigin: true }));
app.use('/api/orders', createProxyMiddleware({ target: process.env.ORDERS_URL, changeOrigin: true }));

app.get('/api/preview', async (req, res) => {
  const target = req.query.url;
  const response = await axios.get(target, { timeout: 5000 });
  res.send(response.data);
});

app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});

app.listen(8080, () => console.log('gateway listening on 8080'));
