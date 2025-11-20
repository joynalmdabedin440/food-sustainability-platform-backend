// ==================== IMPORTS ====================
const express = require('express');
const { MongoClient, ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();

// ==================== MIDDLEWARE ====================
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cors({
  origin: process.env.CORS_ORIGIN || 'http://localhost:3000',
  credentials: true,
}));

// Create uploads directory if it doesn't exist
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir);
}
app.use('/uploads', express.static(uploadsDir));

// ==================== MONGODB CONNECTION ====================
let db;
const client = new MongoClient(process.env.MONGO_URI);

async function connectDB() {
  try {
    await client.connect();
    db = client.db(process.env.DB_NAME || 'food-sustainability');
    console.log('✅ MongoDB Atlas Connected Successfully');
  } catch (error) {
    console.error('❌ MongoDB Connection Error:', error.message);
    process.exit(1);
  }
}

connectDB();

// Collections getter functions
const getCollection = (name) => db.collection(name);

// ==================== UTILITIES ====================

// Generate JWT Token
const generateToken = (id) => {
  return jwt.sign({ id }, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRE || '30d',
  });
};

// Auth Middleware
const protect = async (req, res, next) => {
  let token;

  if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
    try {
      token = req.headers.authorization.split(' ')[1];
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      
      const users = getCollection('users');
      const user = await users.findOne({ _id: new ObjectId(decoded.id) });
      
      if (!user) {
        return res.status(401).json({ message: 'User not found' });
      }
      
      delete user.password; // Remove password from user object
      req.user = user;
      next();
    } catch (error) {
      return res.status(401).json({ message: 'Not authorized, token failed' });
    }
  } else {
    return res.status(401).json({ message: 'Not authorized, no token' });
  }
};

// Multer Upload Configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    cb(null, `${file.fieldname}-${Date.now()}${path.extname(file.originalname)}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
  fileFilter: (req, file, cb) => {
    const filetypes = /jpg|jpeg|png|gif/;
    const extname = filetypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = filetypes.test(file.mimetype);
    if (extname && mimetype) {
      return cb(null, true);
    }
    cb(new Error('Images only (jpg, jpeg, png, gif)'));
  },
});

// ==================== AUTH ROUTES ====================

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: 'Please provide all fields' });
    }

    const users = getCollection('users');
    
    // Check if user exists
    const userExists = await users.findOne({ email: email.toLowerCase() });
    if (userExists) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const result = await users.insertOne({
      name,
      email: email.toLowerCase(),
      password: hashedPassword,
      location: '',
      householdSize: 1,
      budget: 0,
      dietaryPreferences: 'none',
      profileImage: '',
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const user = await users.findOne({ _id: result.insertedId });
    delete user.password;

    res.status(201).json({
      _id: user._id,
      name: user.name,
      email: user.email,
      token: generateToken(user._id),
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: 'Please provide email and password' });
    }

    const users = getCollection('users');
    const user = await users.findOne({ email: email.toLowerCase() });

    if (!user) {
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    // Check password
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    res.json({
      _id: user._id,
      name: user.name,
      email: user.email,
      token: generateToken(user._id),
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Get Current User
app.get('/api/auth/me', protect, async (req, res) => {
  try {
    res.json(req.user);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ==================== INVENTORY ROUTES ====================

// Get All Inventory Items
app.get('/api/inventory', protect, async (req, res) => {
  try {
    const inventory = getCollection('inventory');
    const items = await inventory
      .find({ userId: new ObjectId(req.user._id) })
      .sort({ createdAt: -1 })
      .toArray();
    
    res.json(items);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Get Single Inventory Item
app.get('/api/inventory/:id', protect, async (req, res) => {
  try {
    const inventory = getCollection('inventory');
    const item = await inventory.findOne({
      _id: new ObjectId(req.params.id),
      userId: new ObjectId(req.user._id),
    });

    if (!item) {
      return res.status(404).json({ message: 'Item not found' });
    }

    res.json(item);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Create Inventory Item
app.post('/api/inventory', protect, async (req, res) => {
  try {
    const { name, category, quantity, unit, expiryDate, notes } = req.body;

    if (!name || !category || quantity === undefined || !expiryDate) {
      return res.status(400).json({ message: 'Please provide all required fields' });
    }

    // Calculate status based on expiry date
    const today = new Date();
    const expiry = new Date(expiryDate);
    const daysUntilExpiry = Math.ceil((expiry - today) / (1000 * 60 * 60 * 24));
    
    let status = 'good';
    if (daysUntilExpiry < 0) {
      status = 'expired';
    } else if (daysUntilExpiry <= 3) {
      status = 'expiring';
    }

    const inventory = getCollection('inventory');
    const result = await inventory.insertOne({
      userId: new ObjectId(req.user._id),
      name,
      category,
      quantity: Number(quantity),
      unit: unit || 'pieces',
      expiryDate: new Date(expiryDate),
      purchaseDate: new Date(),
      status,
      image: '',
      notes: notes || '',
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const item = await inventory.findOne({ _id: result.insertedId });
    res.status(201).json(item);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Update Inventory Item
app.put('/api/inventory/:id', protect, async (req, res) => {
  try {
    const { name, category, quantity, unit, expiryDate, notes } = req.body;

    const inventory = getCollection('inventory');
    const item = await inventory.findOne({
      _id: new ObjectId(req.params.id),
      userId: new ObjectId(req.user._id),
    });

    if (!item) {
      return res.status(404).json({ message: 'Item not found' });
    }

    // Calculate new status if expiry date is updated
    let status = item.status;
    if (expiryDate) {
      const today = new Date();
      const expiry = new Date(expiryDate);
      const daysUntilExpiry = Math.ceil((expiry - today) / (1000 * 60 * 60 * 24));
      
      if (daysUntilExpiry < 0) {
        status = 'expired';
      } else if (daysUntilExpiry <= 3) {
        status = 'expiring';
      } else {
        status = 'good';
      }
    }

    const updateData = {
      name: name || item.name,
      category: category || item.category,
      quantity: quantity !== undefined ? Number(quantity) : item.quantity,
      unit: unit || item.unit,
      expiryDate: expiryDate ? new Date(expiryDate) : item.expiryDate,
      notes: notes !== undefined ? notes : item.notes,
      status,
      updatedAt: new Date(),
    };

    await inventory.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: updateData }
    );

    const updatedItem = await inventory.findOne({ _id: new ObjectId(req.params.id) });
    res.json(updatedItem);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Delete Inventory Item
app.delete('/api/inventory/:id', protect, async (req, res) => {
  try {
    const inventory = getCollection('inventory');
    const result = await inventory.deleteOne({
      _id: new ObjectId(req.params.id),
      userId: new ObjectId(req.user._id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({ message: 'Item not found' });
    }

    res.json({ message: 'Item removed successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ==================== LOG ROUTES ====================

// Get All Logs
app.get('/api/logs', protect, async (req, res) => {
  try {
    const logs = getCollection('logs');
    const userLogs = await logs
      .find({ userId: new ObjectId(req.user._id) })
      .sort({ logDate: -1 })
      .toArray();
    
    res.json(userLogs);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Create Log
app.post('/api/logs', protect, async (req, res) => {
  try {
    const { item, quantity, category, logDate, notes } = req.body;

    if (!item || quantity === undefined || !category) {
      return res.status(400).json({ message: 'Please provide all required fields' });
    }

    const logs = getCollection('logs');
    const result = await logs.insertOne({
      userId: new ObjectId(req.user._id),
      item,
      quantity: Number(quantity),
      category,
      logDate: logDate ? new Date(logDate) : new Date(),
      notes: notes || '',
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const log = await logs.findOne({ _id: result.insertedId });
    res.status(201).json(log);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Delete Log
app.delete('/api/logs/:id', protect, async (req, res) => {
  try {
    const logs = getCollection('logs');
    const result = await logs.deleteOne({
      _id: new ObjectId(req.params.id),
      userId: new ObjectId(req.user._id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({ message: 'Log not found' });
    }

    res.json({ message: 'Log removed successfully' });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ==================== RESOURCE ROUTES ====================

// Get All Resources
app.get('/api/resources', async (req, res) => {
  try {
    const resources = getCollection('resources');
    const allResources = await resources
      .find({ isActive: true })
      .sort({ createdAt: -1 })
      .toArray();
    
    res.json(allResources);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Get Resources by Category
app.get('/api/resources/category/:category', async (req, res) => {
  try {
    const resources = getCollection('resources');
    const categoryResources = await resources
      .find({ category: req.params.category, isActive: true })
      .toArray();
    
    res.json(categoryResources);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ==================== PROFILE ROUTES ====================

// Get Profile
app.get('/api/profile', protect, async (req, res) => {
  try {
    res.json(req.user);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Update Profile
app.put('/api/profile', protect, async (req, res) => {
  try {
    const { name, email, location, householdSize, budget, dietaryPreferences, password } = req.body;

    const users = getCollection('users');
    const updateData = {
      name: name || req.user.name,
      email: email || req.user.email,
      location: location !== undefined ? location : req.user.location,
      householdSize: householdSize !== undefined ? Number(householdSize) : req.user.householdSize,
      budget: budget !== undefined ? Number(budget) : req.user.budget,
      dietaryPreferences: dietaryPreferences || req.user.dietaryPreferences,
      updatedAt: new Date(),
    };

    // Hash new password if provided
    if (password) {
      updateData.password = await bcrypt.hash(password, 10);
    }

    await users.updateOne(
      { _id: new ObjectId(req.user._id) },
      { $set: updateData }
    );

    const updatedUser = await users.findOne({ _id: new ObjectId(req.user._id) });
    delete updatedUser.password;

    res.json(updatedUser);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ==================== UPLOAD ROUTES ====================

// Upload Image
app.post('/api/upload', protect, upload.single('image'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ message: 'No file uploaded' });
    }

    res.json({
      message: 'Image uploaded successfully',
      filePath: `/uploads/${req.file.filename}`,
      fileName: req.file.filename,
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ==================== ERROR HANDLING ====================

// 404 Handler
app.use((req, res) => {
  res.status(404).json({ message: 'Route not found' });
});

// Error Handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({
    message: 'Something went wrong!',
    error: process.env.NODE_ENV === 'development' ? err.message : {},
  });
});

// ==================== SERVER ====================

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📊 Environment: ${process.env.NODE_ENV || 'development'}`);
});

// Handle unhandled promise rejections
process.on('unhandledRejection', (err) => {
  console.error('❌ Unhandled Rejection:', err.message);
  client.close();
  process.exit(1);
});