const jwt = require('jsonwebtoken');

/**
 * JWT Authentication Middleware
 * Verifies JWT tokens in request headers and validates their authenticity
 */

/**
 * Middleware function to verify JWT tokens
 * Expects token in Authorization header: "Bearer <token>"
 * 
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 */
const verifyToken = (req, res, next) => {
  // Extract the Authorization header
  const authHeader = req.headers['authorization'];
  
  // Extract token from "Bearer <token>" format
  const token = authHeader && authHeader.split(' ')[1];
  
  // If no token is provided, return 401 Unauthorized
  if (!token) {
    return res.status(401).json({
      error: 'No token provided',
      message: 'Authorization token is required'
    });
  }

  try {
    // Verify the token using the secret key
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key');
    
    // Attach decoded token payload to request object for use in route handlers
    req.user = decoded;
    
    // Proceed to the next middleware/route handler
    next();
  } catch (error) {
    // Handle different JWT verification errors
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        error: 'Token expired',
        message: 'Your authentication token has expired. Please login again.'
      });
    }
    
    if (error.name === 'JsonWebTokenError') {
      return res.status(403).json({
        error: 'Invalid token',
        message: 'The provided token is invalid or malformed'
      });
    }
    
    // Handle any other errors
    return res.status(403).json({
      error: 'Token verification failed',
      message: error.message
    });
  }
};

/**
 * Optional: Role-based access control middleware
 * Checks if user has required role to access a resource
 * 
 * @param {string|Array} requiredRoles - Role(s) required to access the route
 * @returns {Function} Middleware function
 */
const authorize = (requiredRoles) => {
  return (req, res, next) => {
    // Ensure user has been authenticated
    if (!req.user) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'User not authenticated'
      });
    }

    // Normalize requiredRoles to array
    const roles = Array.isArray(requiredRoles) ? requiredRoles : [requiredRoles];
    
    // Check if user has one of the required roles
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'User does not have permission to access this resource'
      });
    }

    next();
  };
};

/**
 * Optional: Generate JWT token
 * Used for login endpoints to create tokens for authenticated users
 * 
 * @param {Object} payload - User data to encode in token
 * @param {number} expiresIn - Token expiration time (default: 24 hours)
 * @returns {string} JWT token
 */
const generateToken = (payload, expiresIn = '24h') => {
  return jwt.sign(payload, process.env.JWT_SECRET || 'your-secret-key', {
    expiresIn
  });
};

// Export middleware functions
module.exports = {
  verifyToken,
  authorize,
  generateToken
};
