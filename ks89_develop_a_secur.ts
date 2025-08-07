import * as bcrypt from 'bcrypt';
import * as jwt from 'jsonwebtoken';
import * as express from 'express';
import * as bodyParser from 'body-parser';

interface IUser {
  id: number;
  username: string;
  password: string;
}

class SecurityDashboard {
  private users: IUser[] = [];
  private secretKey: string = 'MY_SECRET_KEY';

  constructor() {
    this.users.push({ id: 1, username: 'admin', password: this.hashPassword('password123') });
  }

  private hashPassword(password: string): string {
    return bcrypt.hashSync(password, 10);
  }

  private verifyPassword(input: string, stored: string): boolean {
    return bcrypt.compareSync(input, stored);
  }

  private generateToken(user: IUser): string {
    return jwt.sign({ userId: user.id, username: user.username }, this.secretKey, { expiresIn: '1h' });
  }

  public async authenticate(username: string, password: string): Promise<string | null> {
    const user = this.users.find((user) => user.username === username);
    if (user && this.verifyPassword(password, user.password)) {
      return this.generateToken(user);
    }
    return null;
  }

  public async validateToken(token: string): Promise<boolean> {
    try {
      jwt.verify(token, this.secretKey);
      return true;
    } catch (err) {
      return false;
    }
  }
}

const app = express();
app.use(bodyParser.json());

const dashboard = new SecurityDashboard();

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const token = dashboard.authenticate(username, password);
  if (token) {
    res.json({ token });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

app.post('/validate', (req, res) => {
  const { token } = req.body;
  const isValid = dashboard.validateToken(token);
  if (isValid) {
    res.json({ valid: true });
  } else {
    res.status(401).json({ error: 'Invalid token' });
  }
});

app.listen(3000, () => {
  console.log('Security Dashboard running on port 3000');
});