const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname)));

// Ligação completa à base de dados PostgreSQL
const pool = new Pool({
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  database: process.env.DB_NAME,
});

// Testar a ligação com a base de dados ao iniciar
pool.connect((err, client, release) => {
  if (err) {
    return console.error('Erro ao ligar ao PostgreSQL no pgAdmin:', err.stack);
  }
  console.log('Conexão ao PostgreSQL (jad_barber) estabelecida com sucesso!');
  release();
});

// Rota de Registo de Utilizador (F01)
app.post('/api/registar', async (req, res) => {
  console.log("=== PEDIDO DE REGISTO RECEBIDO ===", req.body);
  const { nome_completo, email, telemovel, palavra_passe, confirmacao_palavra_passe } = req.body;

  if (!nome_completo || !email || !telemovel || !palavra_passe) {
    return res.status(400).json({ erro: 'Por favor, preencha todos os campos obrigatórios.' });
  }

  if (palavra_passe !== confirmacao_palavra_passe) {
    return res.status(400).json({ erro: 'As palavras-passe não coincidem.' });
  }

  if (palavra_passe.length < 8) {
    return res.status(400).json({ erro: 'A palavra-passe deve ter pelo menos 8 caracteres.' });
  }

  try {
    const emailExistente = await pool.query('SELECT * FROM utilizadores WHERE email = $1', [email]);
    if (emailExistente.rows.length > 0) {
      return res.status(400).json({ erro: 'Este e-mail já se encontra registado.' });
    }

    // Encriptar a palavra-passe com bcrypt
    const hashPasse = await bcrypt.hash(palavra_passe, 10);

    // Inserir utilizador na tabela (ID de perfil 1 = Cliente)
    const novoUtilizador = await pool.query(
      `INSERT INTO utilizadores (nome_completo, email, telemovel, palavra_passe, id_perfil)
       VALUES ($1, $2, $3, $4, 1) RETURNING id_utilizador, nome_completo, email`,
      [nome_completo, email, telemovel, hashPasse]
    );

    console.log("Novo utilizador inserido no pgAdmin:", novoUtilizador.rows[0]);

    res.status(201).json({
      mensagem: 'Conta criada com sucesso!',
      utilizador: novoUtilizador.rows[0]
    });
  } catch (err) {
    console.error('Erro na query de registo:', err);
    res.status(500).json({ erro: 'Erro interno no servidor ao registar.' });
  }
});

// Rota de Login (F01)
app.post('/api/login', async (req, res) => {
  console.log("=== PEDIDO DE LOGIN RECEBIDO ===", req.body.email);
  const { email, palavra_passe } = req.body;

  if (!email || !palavra_passe) {
    return res.status(400).json({ erro: 'Preencha o e-mail e a palavra-passe.' });
  }

  try {
    const resultado = await pool.query(
      `SELECT u.*, p.nome_perfil 
       FROM utilizadores u 
       JOIN perfis p ON u.id_perfil = p.id_perfil 
       WHERE u.email = $1`,
      [email]
    );

    if (resultado.rows.length === 0) {
      return res.status(401).json({ erro: 'E-mail ou palavra-passe incorretos.' });
    }

    const utilizador = resultado.rows[0];

    const senhaValida = await bcrypt.compare(palavra_passe, utilizador.palavra_passe);
    if (!senhaValida) {
      return res.status(401).json({ erro: 'E-mail ou palavra-passe incorretos.' });
    }

    // Redirecionamento automático por perfil de acesso
    let redirecionarPara = 'cliente-dashboard.html';
    if (utilizador.nome_perfil === 'Barbeiro') redirecionarPara = 'barbeiro-agenda.html';
    if (utilizador.nome_perfil === 'Administrador') redirecionarPara = 'admin-painel.html';

    res.json({
      mensagem: 'Login efetuado com sucesso!',
      utilizador: {
        nome: utilizador.nome_completo,
        email: utilizador.email,
        perfil: utilizador.nome_perfil
      },
      redirecionarPara
    });
  } catch (err) {
    console.error('Erro na query de login:', err);
    res.status(500).json({ erro: 'Erro interno no servidor ao efetuar login.' });
  }
});

// Inicialização do servidor Express
app.listen(port, () => {
  console.log(`Servidor JAD BARBER ativo em http://localhost:${port}`);
});