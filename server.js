require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;

app.use(cors());
app.use(express.json());

// Connect to MongoDB
mongoose.connect(process.env.MONGO_URI).then(() => {
    console.log('MongoDB connected');
}).catch(err => {
    console.error('MongoDB connection error:', err);
});

// User Schema and Model
const userSchema = new mongoose.Schema({
    email: { type: String, unique: true, required: true },
    password: { type: String, required: true },
});
const User = mongoose.model('User', userSchema);

// Todo Schema and Model
const todoSchema = new mongoose.Schema({
    text: { type: String, required: true },
    completed: { type: Boolean, default: false },
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
});
const Todo = mongoose.model('Todo', todoSchema);

// Middleware to verify JWT token
const authMiddleware = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.status(401).json({ message: 'Authorization header missing' });

    const token = authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Token missing' });

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
            console.error("JWT Verification Error:", err);
            return res.status(401).json({ message: 'Invalid token' });
        }
        req.userId = decoded.id;
        next();
    });
};

// Register route (optional, for testing)
app.post('/api/register', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password required' });

    try {
        const existingUser = await User.findOne({ email });
        if (existingUser) return res.status(400).json({ message: 'User already exists' });

        const hashedPassword = await bcrypt.hash(password, 10);
        const user = new User({ email, password: hashedPassword });
        await user.save();

        res.json({ success: true, message: 'User registered successfully' });
    } catch (err) {
        res.status(500).json({ message: 'Server error during registration' });
    }
});

// Login route
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password required' });

    try {
        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ message: 'Invalid credentials' });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ message: 'Invalid credentials' });

        const token = jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ success: true, token, message: 'Login successful' });
    } catch (err) {
        res.status(500).json({ message: 'Server error during login' });
    }
});

// --- TODO ROUTES ---

// Get all todos for the logged-in user
app.get('/api/todos', authMiddleware, async (req, res) => {
    try {
        const todos = await Todo.find({ user: req.userId });
        res.json(todos);
    } catch (err) {
        res.status(500).json({ message: 'Server error fetching todos' });
    }
});

// Add a new todo
app.post('/api/todos', authMiddleware, async (req, res) => {
    const { text } = req.body;
    if (!text) return res.status(400).json({ message: 'Text field is required' });

    try {
        const newTodo = new Todo({
            text,
            user: req.userId,
        });
        await newTodo.save();
        res.status(201).json(newTodo);
    } catch (err) {
        res.status(500).json({ message: 'Server error creating todo' });
    }
});

// Update a todo's completion status
app.put('/api/todos/:id', authMiddleware, async (req, res) => {
    const { id } = req.params;
    const { completed } = req.body;

    try {
        const todo = await Todo.findOneAndUpdate(
            { _id: id, user: req.userId },
            { completed },
            { new: true, runValidators: true }
        );

        if (!todo) return res.status(404).json({ message: 'Todo not found or not authorized' });
        res.json(todo);
    } catch (err) {
        res.status(500).json({ message: 'Server error updating todo' });
    }
});

// Delete a todo
app.delete('/api/todos/:id', authMiddleware, async (req, res) => {
    const { id } = req.params;

    try {
        const result = await Todo.findOneAndDelete({ _id: id, user: req.userId });

        if (!result) return res.status(404).json({ message: 'Todo not found or not authorized' });
        res.json({ message: 'Todo deleted successfully' });
    } catch (err) {
        res.status(500).json({ message: 'Server error deleting todo' });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});