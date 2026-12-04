import express from 'express';
import cors from 'cors';
import { initDatabase } from './database/db.js';
import networkRoutes from './routes/networkRoutes.js';
import routeRoutes from './routes/routeRoutes.js';
import handoverRoutes from './routes/handoverRoutes.js';
import analyticsRoutes from './routes/analyticsRoutes.js';
import settingsRoutes from './routes/settingsRoutes.js';
import { errorHandler } from './middleware/errorHandler.js';

const app = express();
const PORT = process.env.PORT || 5000;

// Initialize Database
initDatabase();

// Middleware
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json());

// Request logging middleware
app.use((req, res, next) => {
  if (!req.url.startsWith('/api/health')) {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
  }
  next();
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ONLINE',
    system: 'CALLROUTE Intelligent Mobile Call Routing & Handover Management System',
    version: '1.0.0',
    timestamp: new Date().toISOString(),
  });
});

// Register API Routes
app.use('/api', networkRoutes);
app.use('/api/routes', routeRoutes);
app.use('/api/handover', handoverRoutes);
app.use('/api/analytics', analyticsRoutes);
app.use('/api/settings', settingsRoutes);

// Error handling middleware
app.use(errorHandler);

// Start server if main module
let server;
if (process.env.NODE_ENV !== 'test') {
  server = app.listen(PORT, () => {
    console.log(`================================================================`);
    console.log(`CALLROUTE Backend Server successfully running on port ${PORT}`);
    console.log(`API Base: http://localhost:${PORT}/api`);
    console.log(`Health Check: http://localhost:${PORT}/api/health`);
    console.log(`================================================================`);
  });
}

// Graceful shutdown
process.on('SIGINT', () => {
  console.log('Shutting down server gracefully...');
  server.close(() => {
    console.log('CALLROUTE Server terminated.');
    process.exit(0);
  });
});

export default app;
