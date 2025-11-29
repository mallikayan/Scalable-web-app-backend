// ===== Imports =====
import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import mongoose from "mongoose";

const app = express();
app.use(express.json());
app.use(cors());

// ===== MongoDB Connection =====
mongoose
  .connect("mongodb://127.0.0.1:27017/authapp")
  .then(() => console.log("MongoDB Connected"))
  .catch((err) => console.error(err));

// ===== User Schema =====
const userSchema = new mongoose.Schema({
  name: { type: String, default: "" },
  avatar: { type: String, default: "" },
   phone: { type: String, default: "" },

  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }
});
const User = mongoose.model("User", userSchema);

// ===== Task Schema =====
const taskSchema = new mongoose.Schema({
  title: { type: String, required: true },
  description: { type: String },
  completed: { type: Boolean, default: false },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }
});
const Task = mongoose.model("Task", taskSchema);

// ===== JWT Secret =====
const JWT_SECRET = "AYan";

// ===== Generate Token =====
function generateToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, {
    expiresIn: "1d"
  });
}

// ===== Auth Middleware =====
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token)
    return res.status(401).json({ message: "No token provided" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(403).json({ message: "Invalid or expired token" });
  }
}

// =========================================================
// 🔹 AUTH ROUTES
// =========================================================

// Register
app.post("/api/register", async (req, res) => {
  const { email, password, name } = req.body;

  if (!email || !password)
    return res.status(400).json({ message: "Email & password required" });

  const exists = await User.findOne({ email });
  if (exists)
    return res.status(409).json({ message: "User already exists" });

  const hashed = await bcrypt.hash(password, 10);

  const user = new User({
    email,
    password: hashed,
    name: name || ""
  });

  await user.save();
  res.json({ message: "Registered successfully" });
});

// Login
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;

  const user = await User.findOne({ email });
  if (!user)
    return res.status(404).json({ message: "User not found" });

  const match = await bcrypt.compare(password, user.password);
  if (!match)
    return res.status(401).json({ message: "Invalid credentials" });

  const token = generateToken(user);

  res.json({
    token,
    user: { name: user.name, email: user.email, avatar: user.avatar }
  });
});

// =========================================================
// 🔹 PROFILE ROUTES
// =========================================================


// GET PROFILE
app.get("/api/profile", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password");
    if (!user) return res.status(404).json({ message: "User not found" });
    res.json({ user });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// UPDATE PROFILE
app.put("/api/profile", authMiddleware, async (req, res) => {
  const { name, phone, avatar, password } = req.body;

  try {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ message: "User not found" });

    if (name) user.name = name;
    if (phone) user.phone = phone;
    if (avatar) user.avatar = avatar;
    if (password) {
      user.password = await bcrypt.hash(password, 10);
    }

    await user.save();
    res.json({ message: "Profile updated successfully", user });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// =========================================================
// 🔹 TASK ROUTES
// =========================================================

// CREATE Task
app.post("/api/tasks", authMiddleware, async (req, res) => {
  const { title, description } = req.body;

  const task = new Task({
    title,
    description,
    userId: req.user.id
  });

  await task.save();
  res.json({ message: "Task created", task });
});

// GET All Tasks
app.get("/api/tasks", authMiddleware, async (req, res) => {
  const tasks = await Task.find({ userId: req.user.id });
  res.json(tasks);
});

// GET Single Task
app.get("/api/tasks/:id", authMiddleware, async (req, res) => {
  const task = await Task.findOne({
    _id: req.params.id,
    userId: req.user.id
  });

  if (!task) return res.status(404).json({ message: "Task not found" });

  res.json(task);
});

// UPDATE Task
app.put("/api/tasks/:id", authMiddleware, async (req, res) => {
  const { title, description, completed } = req.body;

  const task = await Task.findOneAndUpdate(
    { _id: req.params.id, userId: req.user.id },
    { title, description, completed },
    { new: true }
  );

  if (!task) return res.status(404).json({ message: "Task not found" });

  res.json({ message: "Task updated", task });
});

// DELETE Task
app.delete("/api/tasks/:id", authMiddleware, async (req, res) => {
  await Task.findOneAndDelete({ _id: req.params.id, userId: req.user.id });
  res.json({ message: "Task deleted" });
});

// =========================================================
// 🚀 START SERVER
// =========================================================
app.listen(5000, () =>
  console.log("Server running on http://localhost:5000")
);
