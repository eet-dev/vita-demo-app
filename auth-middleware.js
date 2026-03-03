const jwt = require('jsonwebtoken');

/**
 * JWT Authentication Middleware
 * Verifies JWT tokens in request headers and validates their authenticity
 */

// Simple logging utility for audit trails
const auditLog = (level, message, metadata = {}) => {
  const timestamp = new Date().toISOString();
  console.log(JSON.stringify({
    timestamp,
    level,
    message,
    ...metadata
  }));
};

/**
 * Validate that JWT_SECRET is configured
 * Throws error if not set during module initialization
 */
const validateJWTSecret = () => {
  if (!process.env.JWT_SECRET) {
    throw new Error('JWT_SECRET environment variable is not set. This is required for token operations.');
  }
};

/**
 * Middleware function to verify JWT tokens
 * Expects token in Authorization header: "Bearer <token>"
 * 
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 */
const verifyToken = (req, res, next) => {
  try {
    validateJWTSecret();
  } catch (error) {
    auditLog('error', 'JWT_SECRET not configured', {
      error: error.message
    });
    return res.status(500).json({
      error: 'Server configuration error',
      message: 'Authentication is not properly configured'
    });
  }

  // Extract the Authorization header
  const authHeader = req.headers['authorization'];
  
  // Extract token from "Bearer <token>" format
  const token = authHeader && authHeader.split(' ')[1];
  
  // If no token is provided, return 401 Unauthorized
  if (!token) {
    auditLog('warn', 'No token provided in request', {
      ip: req.ip,
      path: req.path
    });
    return res.status(401).json({
      error: 'No token provided',
      message: 'Authorization token is required'
    });
  }

  try {
    // Verify the token using the secret key
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    // Attach decoded token payload to request object for use in route handlers
    req.user = decoded;
    
    // Proceed to the next middleware/route handler
    next();
  } catch (error) {
    // Handle different JWT verification errors
    if (error.name === 'TokenExpiredError') {
      auditLog('warn', 'Token verification failed: token expired', {
        ip: req.ip,
        path: req.path,
        expiredAt: error.expiredAt
      });
      return res.status(401).json({
        error: 'Token expired',
        message: 'Your authentication token has expired. Please login again.',
        code: 'TOKEN_EXPIRED'
      });
    }
    
    if (error.name === 'JsonWebTokenError') {
      auditLog('warn', 'Token verification failed: invalid token', {
        ip: req.ip,
        path: req.path,
        errorMessage: error.message
      });
      return res.status(403).json({
        error: 'Invalid token',
        message: 'The provided token is invalid or malformed',
        code: 'INVALID_TOKEN'
      });
    }
    
    // Handle any other errors
    auditLog('error', 'Token verification failed: unknown error', {
      ip: req.ip,
      path: req.path,
      errorName: error.name,
      errorMessage: error.message
    });
    return res.status(403).json({
      error: 'Token verification failed',
      message: error.message,
      code: 'VERIFICATION_FAILED'
    });
  }
};

/**
 * Optional: Role-based access control middleware
 * Checks if user has required role to access a resource
 * Role comparison is case-insensitive
 * 
 * @param {string|Array} requiredRoles - Role(s) required to access the route
 * @returns {Function} Middleware function
 * @throws {Error} If requiredRoles is invalid or not provided
 */
const authorize = (requiredRoles) => {
  // Validate input
  if (!requiredRoles) {
    throw new Error('requiredRoles parameter is required for authorize middleware');
  }

  if (typeof requiredRoles !== 'string' && !Array.isArray(requiredRoles)) {
    throw new Error('requiredRoles must be a string or array of strings');
  }

  // Normalize requiredRoles to array and convert to lowercase
  const normalizedRoles = Array.isArray(requiredRoles) 
    ? requiredRoles.map(role => {
        if (typeof role !== 'string') {
          throw new Error('All roles must be strings');
        }
        return role.toLowerCase();
      })
    : [requiredRoles.toLowerCase()];

  return (req, res, next) => {
    // Ensure user has been authenticated
    if (!req.user) {
      auditLog('warn', 'Authorization failed: user not authenticated', {
        ip: req.ip,
        path: req.path
      });
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'User not authenticated',
        code: 'NOT_AUTHENTICATED'
      });
    }

    // Get user role and convert to lowercase for case-insensitive comparison
    const userRole = req.user.role ? req.user.role.toLowerCase() : null;

    // Check if user has one of the required roles
    if (!userRole || !normalizedRoles.includes(userRole)) {
      auditLog('warn', 'Authorization failed: insufficient permissions', {
        ip: req.ip,
        path: req.path,
        userId: req.user.id || req.user.userId,
        userRole: userRole,
        requiredRoles: normalizedRoles
      });
      return res.status(403).json({
        error: 'Forbidden',
        message: 'User does not have permission to access this resource',
        code: 'INSUFFICIENT_PERMISSIONS'
      });
    }

    next();
  };
};

/**
 * Optional: Generate JWT token
 * Used for login endpoints to create tokens for authenticated users
 * 
 * @param {Object} payload - User data to encode in token (must be an object)
 * @param {number} expiresIn - Token expiration time (default: 1h)
 * @returns {string} JWT token
 * @throws {Error} If payload is invalid
 */
const generateToken = (payload, expiresIn = '1h') => {
  // Validate payload
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('payload must be a non-null object');
  }

  if (Object.keys(payload).length === 0) {
    throw new Error('payload cannot be an empty object');
  }

  try {
    validateJWTSecret();
  } catch (error) {
    auditLog('error', 'JWT_SECRET not configured during token generation', {
      error: error.message
    });
    throw error;
  }

  try {
    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn
    });
    
    auditLog('info', 'Token generated successfully', {
      userId: payload.id || payload.userId,
      expiresIn
    });

    return token;
  } catch (error) {
    auditLog('error', 'Token generation failed', {
      errorMessage: error.message,
      userId: payload.id || payload.userId
    });
    throw error;
  }
};

/**
 * Optional: Generate refresh token for token renewal
 * Refresh tokens have longer expiration and are used to obtain new access tokens
 * 
 * @param {Object} payload - User data to encode in refresh token
 * @param {string} expiresIn - Refresh token expiration time (default: 7 days)
 * @returns {string} Refresh token
 */
const generateRefreshToken = (payload, expiresIn = '7d') => {
  // Validate payload
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('payload must be a non-null object');
  }

  try {
    validateJWTSecret();
  } catch (error) {
    auditLog('error', 'JWT_SECRET not configured during refresh token generation', {
      error: error.message
    });
    throw error;
  }

  try {
    const refreshToken = jwt.sign(
      { ...payload, type: 'refresh' },
      process.env.JWT_SECRET,
      { expiresIn }
    );

    auditLog('info', 'Refresh token generated successfully', {
      userId: payload.id || payload.userId,
      expiresIn
    });

    return refreshToken;
  } catch (error) {
    auditLog('error', 'Refresh token generation failed', {
      errorMessage: error.message,
      userId: payload.id || payload.userId
    });
    throw error;
  }
};

/**
 * Optional: Middleware to refresh expired tokens
 * Accepts a refresh token and returns a new access token
 * 
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 */
const refreshTokenEndpoint = (req, res) => {
  try {
    validateJWTSecret();
  } catch (error) {
    auditLog('error', 'JWT_SECRET not configured during token refresh', {
      error: error.message
    });
    return res.status(500).json({
      error: 'Server configuration error',
      message: 'Token refresh is not properly configured'
    });
  }

  const { refreshToken } = req.body;

  if (!refreshToken) {
    auditLog('warn', 'Token refresh failed: no refresh token provided', {
      ip: req.ip
    });
    return res.status(400).json({
      error: 'Missing refresh token',
      message: 'Refresh token is required in request body',
      code: 'MISSING_REFRESH_TOKEN'
    });
  }

  try {
    // Verify the refresh token
    const decoded = jwt.verify(refreshToken, process.env.JWT_SECRET);

    // Ensure it's actually a refresh token
    if (decoded.type !== 'refresh') {
      auditLog('warn', 'Token refresh failed: token is not a refresh token', {
        ip: req.ip,
        userId: decoded.id || decoded.userId
      });
      return res.status(403).json({
        error: 'Invalid token type',
        message: 'The provided token is not a refresh token',
        code: 'INVALID_TOKEN_TYPE'
      });
    }

    // Create a new access token
    const newAccessToken = generateToken({
      id: decoded.id,
      userId: decoded.userId,
      email: decoded.email,
      role: decoded.role
    });

    auditLog('info', 'Token refreshed successfully', {
      userId: decoded.id || decoded.userId,
      ip: req.ip
    });

    return res.json({
      accessToken: newAccessToken,
      expiresIn: '1h'
    });
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      auditLog('warn', 'Token refresh failed: refresh token expired', {
        ip: req.ip,
        expiredAt: error.expiredAt
      });
      return res.status(401).json({
        error: 'Refresh token expired',
        message: 'Your refresh token has expired. Please login again.',
        code: 'REFRESH_TOKEN_EXPIRED'
      });
    }

    auditLog('error', 'Token refresh failed: verification error', {
      ip: req.ip,
      errorName: error.name,
      errorMessage: error.message
    });
    return res.status(403).json({
      error: 'Token verification failed',
      message: 'The provided refresh token is invalid',
      code: 'INVALID_REFRESH_TOKEN'
    });
  }
};

// Export middleware functions
module.exports = {
  verifyToken,
  authorize,
  generateToken,
  generateRefreshToken,
  refreshTokenEndpoint,
  validateJWTSecret,
  auditLog
};
