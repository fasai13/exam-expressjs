const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2/promise");

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: process.env.DB_PORT,
});

const auth = (req, res, next) => {
  try {
    const authHeader = req.headers["authorization"];

    if (!authHeader) {
      return res.status(401).json({
        message: "ไม่ได้ส่ง Token",
      });
    }

    const token = authHeader.split(" ")[1]; // Bearer <token>

    if (!token) {
      return res.status(401).json({
        message: "รูปแบบ Token ไม่ถูกต้อง",
      });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        return res.status(401).json({
          message: "Token ไม่ถูกต้องหรือหมดอายุ",
        });
      }

      req.user = decoded;
      next();
    });
  } catch (error) {
    return res.status(401).json({
      message: "Unauthorized",
    });
  }
};

const PORT = process.env.PORT;

app.listen(PORT, () => {
  console.log("Server is running on port : " + PORT);
});

app.get("/", (req, res) => {
  res.send("Server is running on port : " + PORT);
});

app.get("/ping", async (req, res) => {
  const [rows] = await pool.query("SELECT now() AS now");
  res.json({
    time: rows[0].now,
  });
});

app.post("/auth/register", async (req, res) => {
  try {
    const {
      firstname,
      fullname,
      lastname,
      username,
      password,
      address,
      phone,
      email,
    } = req.body;

    // ตรวจสอบข้อมูลที่ต้องใช้
    if (!username || !password) {
      return res.status(400).json({
        message: "กรุณากรอกชื่อผู้ใช้และรหัสผ่าน",
      });
    }

    // ตรวจสอบ username ซ้ำ
    const [userCheck] = await pool.query(
      "SELECT * FROM tbl_customers WHERE username = ?",
      [username]
    );

    if (userCheck.length > 0) {
      return res.status(400).json({
        message: "ชื่อนี้มีผู้ใช้งานแล้ว",
      });
    }

    // เข้ารหัสรหัสผ่าน
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    // บันทึกข้อมูลลง database
    const [result] = await pool.query(
      `INSERT INTO tbl_customers
        (firstname, fullname, lastname, username, password, address, phone, email, create_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())`,
      [
        firstname,
        fullname,
        lastname,
        username,
        hashedPassword,
        address,
        phone,
        email,
      ]
    );

    return res.json({
      message: "สมัครสมาชิกสำเร็จ",
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({
      message: "เกิดข้อผิดพลาดภายในระบบ",
    });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    // เช็คว่ากรอกข้อมูลครบไหม
    if (!username || !password) {
      return res.status(400).json({
        message: "กรุณากรอกชื่อผู้ใช้และรหัสผ่าน",
      });
    }

    // ตรวจสอบ username
    const [rows] = await pool.query(
      "SELECT * FROM tbl_customers WHERE username = ?",
      [username]
    );

    if (rows.length === 0) {
      return res.status(400).json({
        message: "ไม่พบชื่อผู้ใช้นี้",
      });
    }

    const user = rows[0];

    // ตรวจสอบ password
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).json({
        message: "รหัสผ่านไม่ถูกต้อง",
      });
    }

    // สร้าง JWT Token อายุ 1 ชั่วโมง
    const token = jwt.sign(
      {
        customer_id: user.customer_id,
        username: user.username,
      },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    return res.json({
      token: token,
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({
      message: "เกิดข้อผิดพลาดภายในระบบ",
    });
  }
});

// ----------------------
// 2.4 API: แสดงข้อมูลลูกค้าทั้งหมด (ต้องมี Token)
// ----------------------
app.get("/customers", auth, async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM tbl_customers");

    res.json({
      customers: rows,
    });
  } catch (err) {
    console.log(err);
    res.status(500).json({
      message: "ไม่สามารถดึงข้อมูลลูกค้าได้",
    });
  }
});

// ----------------------
// 2.5 API: แสดงเมนูอาหารพร้อมข้อมูลร้านอาหาร
// ----------------------
app.get("/menus", async (req, res) => {
  try {
    const [rows] = await pool.query(`
      SELECT 
        m.menu_id,
        m.name AS menu_name,
        m.description AS menu_description,
        m.price,
        m.category,
        
        r.restaurant_id,
        r.name AS restaurant_name,
        r.address AS restaurant_address,
        r.phone AS restaurant_phone,
        r.menu_description AS restaurant_info
      FROM tbl_menus AS m
      JOIN tbl_restaurants AS r
        ON m.restaurant_id = r.restaurant_id
    `);

    res.json({
      menus: rows,
    });
  } catch (err) {
    console.log(err);
    res.status(500).json({
      message: "ไม่สามารถดึงข้อมูลเมนูได้",
    });
  }
});

app.post("/orders", auth, async (req, res) => {
  try {
    const { restaurant_id, menu_id, quantity } = req.body;

    if (!restaurant_id || !menu_id || !quantity) {
      return res.status(400).json({
        message: "กรุณากรอกข้อมูลให้ครบ",
      });
    }

    const customer_id = req.user.customer_id;

    // ดึงราคา menu จาก tbl_menus
    const [menuRows] = await pool.query(
      "SELECT price FROM tbl_menus WHERE menu_id = ? AND restaurant_id = ?",
      [menu_id, restaurant_id]
    );

    if (menuRows.length === 0) {
      return res.status(400).json({
        message: "ไม่พบเมนูหรือร้านอาหารนี้",
      });
    }

    const price = parseFloat(menuRows[0].price);
    const total = price * quantity;

    // บันทึกคำสั่งซื้อ
    const [result] = await pool.query(
      `INSERT INTO tbl_orders
       (customer_id, restaurant_id, menu_id, quantity, price, total, status)
       VALUES (?, ?, ?, ?, ?, ?, 'Processing')`,
      [customer_id, restaurant_id, menu_id, quantity, price, total]
    );

    res.json({
      message: "เพิ่มคำสั่งซื้อเรียบร้อย",
      order_id: result.insertId,
      total: total,
    });
  } catch (err) {
    console.log(err);
    res.status(500).json({
      message: "เกิดข้อผิดพลาดในการเพิ่มคำสั่งซื้อ",
    });
  }
});

app.get("/orders/summary", auth, async (req, res) => {
  try {
    const customer_id = req.user.customer_id;

    // Query รวม orders, customers, menus
    const [rows] = await pool.query(
      `SELECT c.fullname AS customer_name, SUM(o.total) AS total_amount
       FROM tbl_orders AS o
       JOIN tbl_customers AS c ON o.customer_id = c.customer_id
       JOIN tbl_menus AS m ON o.menu_id = m.menu_id
       WHERE o.customer_id = ?
       GROUP BY c.customer_id`,
      [customer_id]
    );

    if (rows.length === 0) {
      return res.json({
        customer_name: "",
        total_amount: 0,
      });
    }

    res.json({
      customer_name: rows[0].customer_name,
      total_amount: parseFloat(rows[0].total_amount),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({
      message: "เกิดข้อผิดพลาดในการดึงข้อมูลรายงานยอดสั่งซื้อ",
    });
  }
});
