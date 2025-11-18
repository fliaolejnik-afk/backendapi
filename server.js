require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const multer = require('multer');
const cloudinary = require('cloudinary').v2;
const { CloudinaryStorage } = require('multer-storage-cloudinary');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

const storage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: {
    folder: 'perfiles_usuarios',
    allowed_formats: ['jpg', 'png', 'jpeg', 'pdf']
  }
});
const upload = multer({ storage: storage });

const response = (res, success, dataOrMsg, status = 200) => {
  if (success) {
    return res.status(status).json({ success: true, ...dataOrMsg });
  }
  return res.status(status).json({ success: false, message: dataOrMsg });
};

app.post('/login', async (req, res) => {
  const { usuario, password } = req.body;
  try {
    const result = await pool.query('select * from usuarios where usuario = $1', [usuario]);
    if (result.rows.length === 0) return response(res, false, 'usuario no encontrado', 404);
    
    const user = result.rows[0];
    if (!user.password) return response(res, false, 'ingresá con tu red social', 400);

    const match = await bcrypt.compare(password, user.password);
    if (!match) return response(res, false, 'contraseña incorrecta', 401);

    delete user.password;
    res.json({ usuario: user });
  } catch (e) {
    console.error(e);
    response(res, false, 'error en el servidor', 500);
  }
});

app.post('/registro', async (req, res) => {
  const { nombre, usuario, email, password } = req.body;
  try {
    const hash = await bcrypt.hash(password, 10);
    await pool.query(
      'insert into usuarios (nombre, usuario, email, password, provider) values ($1, $2, $3, $4, $5)',
      [nombre, usuario, email, hash, 'local']
    );
    res.json({ message: 'usuario creado exitosamente' });
  } catch (e) {
    console.error(e);
    response(res, false, 'error al crear usuario', 500);
  }
});

const socialAuth = async (req, res, provider) => {
  const { email, nombre, foto } = req.body;
  try {
    let result = await pool.query('select * from usuarios where email = $1', [email]);
    let user;

    if (result.rows.length > 0) {
      user = result.rows[0];
    } else {
      const insert = await pool.query(
        'insert into usuarios (email, nombre, provider, profile_picture_url) values ($1, $2, $3, $4) returning *',
        [email, nombre, provider, foto || null]
      );
      user = insert.rows[0];
    }
    
    delete user.password;
    res.json({ success: true, usuario: user });
  } catch (e) {
    console.error(e);
    response(res, false, 'error en auth social', 500);
  }
};

app.post('/api/auth/google', (req, res) => socialAuth(req, res, 'google'));
app.post('/api/auth/facebook', (req, res) => socialAuth(req, res, 'facebook'));
app.post('/api/auth/apple', (req, res) => socialAuth(req, res, 'apple'));

app.get('/api/perfil/:id', async (req, res) => {
  try {
    const result = await pool.query('select * from usuarios where id = $1', [req.params.id]);
    if (result.rows.length === 0) return response(res, false, 'usuario no existe', 404);
    
    const user = result.rows[0];
    delete user.password;
    res.json(user); 
  } catch (e) {
    response(res, false, 'error al obtener perfil', 500);
  }
});

const uploadFields = upload.fields([
  { name: 'profilePicture', maxCount: 1 },
  { name: 'documentScan', maxCount: 1 }
]);

app.put('/api/perfil', uploadFields, async (req, res) => {
  const { userId, nombre, location, phone } = req.body;
  
  const profileUrl = req.files['profilePicture'] ? req.files['profilePicture'][0].path : null;
  const docUrl = req.files['documentScan'] ? req.files['documentScan'][0].path : null;

  try {
    let query = 'update usuarios set ';
    const params = [];
    let idx = 1;

    if (nombre) { query += `nombre = $${idx++}, `; params.push(nombre); }
    if (location) { query += `location = $${idx++}, `; params.push(location); }
    if (phone) { query += `phone = $${idx++}, `; params.push(phone); }
    if (profileUrl) { query += `profile_picture_url = $${idx++}, `; params.push(profileUrl); }
    if (docUrl) { query += `document_scan_url = $${idx++}, `; params.push(docUrl); }

    query = query.slice(0, -2); 
    query += ` where id = $${idx} returning *`;
    params.push(userId);

    const result = await pool.query(query, params);
    
    if (result.rows.length === 0) return response(res, false, 'usuario no encontrado', 404);
    
    res.json({ success: true, usuario: result.rows[0] });
  } catch (e) {
    console.error(e);
    response(res, false, 'error actualizando perfil', 500);
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`servidor corriendo en puerto ${PORT}`);
});
