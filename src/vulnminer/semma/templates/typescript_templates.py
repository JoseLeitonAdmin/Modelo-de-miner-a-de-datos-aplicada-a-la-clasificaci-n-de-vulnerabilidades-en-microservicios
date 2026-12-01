"""Plantillas TypeScript (NestJS) y JavaScript (Express) para el dataset de VulnMiner.

Cada plantilla es un fragmento con granularidad de método/endpoint (o una línea de
contexto con decoradores de clase + el método) y marcadores ``<<...>>`` que el
generador sustituye. Ver ``vulnminer.semma.generator``.
"""
from __future__ import annotations

TS, JS = "typescript", "javascript"
NEST, EXPRESS = "nestjs", "express"


def _t(tid: str, cwe: str, lang: str, code: str, pair: str | None = None,
       framework: str | None = None, artifact_type: str = "source") -> dict:
    d = {
        "id": tid,
        "cwe": cwe,
        "language": lang,
        "framework": framework or (NEST if lang == TS else EXPRESS),
        "artifact_type": artifact_type,
        "code": code,
    }
    if pair:
        d["pair"] = pair
    return d


TEMPLATES: list[dict] = []
_add = TEMPLATES.append

# ===========================================================================
# CWE-89 Inyección SQL
# ===========================================================================
_add(_t("ts-sqli-01", "CWE-89", TS, r'''
async search<<Entities>>(<<inputVar>>: string): Promise<<<Entity>>[]> {
  <<noise>>
  return this.<<entity_s>>Repository.query(
    `SELECT * FROM <<entity>> WHERE <<field>> LIKE '%${<<inputVar>>}%' ORDER BY created_at DESC`,
  );
}
'''))
_add(_t("ts-sqli-01-safe", "NONE", TS, r'''
async search<<Entities>>(<<inputVar>>: string): Promise<<<Entity>>[]> {
  <<noise>>
  return this.<<entity_s>>Repository.query(
    'SELECT * FROM <<entity>> WHERE <<field>> LIKE $1 ORDER BY created_at DESC',
    [`%${<<inputVar>>}%`],
  );
}
''', pair="CWE-89"))

_add(_t("ts-sqli-02", "CWE-89", TS, r'''
async findByStatus(status: string, sort: string) {
  const qb = this.<<entity_s>>Repo.createQueryBuilder('<<entity_s>>');
  qb.where("<<entity_s>>.<<field>> = '" + status + "'");
  <<noise>>
  qb.orderBy('<<entity_s>>.' + sort, 'DESC');
  return qb.getMany();
}
'''))
_add(_t("ts-sqli-02-safe", "NONE", TS, r'''
async findByStatus(status: string, sort: string) {
  const allowedSort = ['createdAt', 'updatedAt', '<<field>>'];
  const column = allowedSort.includes(sort) ? sort : 'createdAt';
  const qb = this.<<entity_s>>Repo.createQueryBuilder('<<entity_s>>');
  qb.where('<<entity_s>>.<<field>> = :status', { status });
  <<noise>>
  qb.orderBy(`<<entity_s>>.${column}`, 'DESC');
  return qb.getMany();
}
''', pair="CWE-89"))

_add(_t("ts-sqli-03", "CWE-89", TS, r'''
@Get('lookup')
async lookup(@Query('<<field>>') <<inputVar>>: string) {
  <<noise>>
  const rows = await this.prisma.$queryRawUnsafe(
    `SELECT id, <<field>> FROM "<<Entity>>" WHERE <<field>> = '${<<inputVar>>}'`,
  );
  return rows;
}
'''))
_add(_t("ts-sqli-03-safe", "NONE", TS, r'''
@Get('lookup')
async lookup(@Query('<<field>>') <<inputVar>>: string) {
  <<noise>>
  const rows = await this.prisma.$queryRaw`
    SELECT id, <<field>> FROM "<<Entity>>" WHERE <<field>> = ${<<inputVar>>}`;
  return rows;
}
''', pair="CWE-89"))

_add(_t("js-sqli-04", "CWE-89", JS, r'''
router.get('/<<entity>>/search', async (req, res, next) => {
  try {
    const term = req.query.q;
    <<noise>>
    const results = await sequelize.query(
      "SELECT * FROM <<entity>> WHERE <<field>> = '" + term + "' LIMIT 50",
      { type: QueryTypes.SELECT }
    );
    res.json(results);
  } catch (err) {
    next(err);
  }
});
'''))
_add(_t("js-sqli-04-safe", "NONE", JS, r'''
router.get('/<<entity>>/search', async (req, res, next) => {
  try {
    const term = req.query.q;
    <<noise>>
    const results = await sequelize.query(
      'SELECT * FROM <<entity>> WHERE <<field>> = :term LIMIT 50',
      { replacements: { term }, type: QueryTypes.SELECT }
    );
    res.json(results);
  } catch (err) {
    next(err);
  }
});
''', pair="CWE-89"))
_add(_t("js-sqli-05-safe", "NONE", JS, r'''
async function find<<Entity>>By<<Field>>(pool, <<inputVar>>) {
  <<noise>>
  const [rows] = await pool.execute(
    'SELECT id, <<field>>, created_at FROM <<entity>> WHERE <<field>> = ?',
    [<<inputVar>>]
  );
  return rows;
}
''', pair="CWE-89"))

# ===========================================================================
# CWE-78 Inyección de comandos
# ===========================================================================
_add(_t("js-cmdi-01", "CWE-78", JS, r'''
router.post('/tools/ping', (req, res) => {
  const { host } = req.body;
  <<noise>>
  exec(`ping -c 3 ${host}`, (error, stdout, stderr) => {
    if (error) {
      return res.status(500).json({ message: 'ping failed' });
    }
    res.json({ output: stdout });
  });
});
'''))
_add(_t("js-cmdi-01-safe", "NONE", JS, r'''
router.post('/tools/ping', (req, res) => {
  const { host } = req.body;
  if (!/^[a-zA-Z0-9.-]{1,253}$/.test(host)) {
    return res.status(400).json({ message: 'invalid host' });
  }
  <<noise>>
  execFile('ping', ['-c', '3', host], (error, stdout) => {
    if (error) {
      return res.status(500).json({ message: 'ping failed' });
    }
    res.json({ output: stdout });
  });
});
''', pair="CWE-78"))

_add(_t("ts-cmdi-02", "CWE-78", TS, r'''
async generateThumbnail(fileName: string, size: string): Promise<string> {
  const output = `/tmp/thumbs/${Date.now()}.png`;
  <<noise>>
  execSync(`convert /data/uploads/${fileName} -resize ${size} ${output}`);
  this.logger.log(`thumbnail generated ${output}`);
  return output;
}
'''))
_add(_t("ts-cmdi-02-safe", "NONE", TS, r'''
async generateThumbnail(fileName: string, size: string): Promise<string> {
  if (!/^\d{2,4}x\d{2,4}$/.test(size)) {
    throw new BadRequestException('invalid size');
  }
  const output = `/tmp/thumbs/${Date.now()}.png`;
  <<noise>>
  await sharp(path.join(UPLOAD_DIR, path.basename(fileName)))
    .resize(...size.split('x').map(Number))
    .toFile(output);
  return output;
}
''', pair="CWE-78"))

_add(_t("ts-cmdi-03", "CWE-78", TS, r'''
@Post('backup')
@UseGuards(JwtAuthGuard)
async backup(@Body('<<field>>') <<inputVar>>: string) {
  <<noise>>
  const { stdout } = await execAsync(
    'pg_dump -U app <<db>> -t ' + <<inputVar>> + ' > /backups/' + <<inputVar>> + '.sql',
  );
  return { ok: true, stdout };
}
'''))
_add(_t("ts-cmdi-03-safe", "NONE", TS, r'''
@Post('backup')
@UseGuards(JwtAuthGuard)
async backup(@Body('<<field>>') <<inputVar>>: string) {
  if (!ALLOWED_TABLES.has(<<inputVar>>)) {
    throw new BadRequestException('unknown table');
  }
  <<noise>>
  const { stdout } = await execFileAsync('pg_dump', ['-U', 'app', '<<db>>', '-t', <<inputVar>>, '-f', `/backups/${<<inputVar>>}.sql`]);
  return { ok: true, stdout };
}
''', pair="CWE-78"))

# ===========================================================================
# CWE-22 Path traversal
# ===========================================================================
_add(_t("js-path-01", "CWE-22", JS, r'''
router.get('/files/:name', (req, res) => {
  const filePath = path.join(__dirname, 'uploads', req.params.name);
  <<noise>>
  res.sendFile(filePath);
});
'''))
_add(_t("js-path-01-safe", "NONE", JS, r'''
router.get('/files/:name', (req, res) => {
  const baseDir = path.resolve(__dirname, 'uploads');
  const filePath = path.resolve(baseDir, req.params.name);
  if (!filePath.startsWith(baseDir + path.sep)) {
    return res.status(400).json({ error: 'invalid file' });
  }
  <<noise>>
  res.sendFile(filePath);
});
''', pair="CWE-22"))

_add(_t("ts-path-02", "CWE-22", TS, r'''
@Get('reports/:file')
async download(@Param('file') file: string, @Res() res: Response) {
  <<noise>>
  const content = await fs.promises.readFile(path.join(this.reportsDir, file));
  res.setHeader('Content-Type', 'application/pdf');
  res.send(content);
}
'''))
_add(_t("ts-path-02-safe", "NONE", TS, r'''
@Get('reports/:file')
async download(@Param('file') file: string, @Res() res: Response) {
  const resolved = path.resolve(this.reportsDir, path.basename(file));
  if (!resolved.startsWith(path.resolve(this.reportsDir))) {
    throw new ForbiddenException();
  }
  <<noise>>
  const content = await fs.promises.readFile(resolved);
  res.setHeader('Content-Type', 'application/pdf');
  res.send(content);
}
''', pair="CWE-22"))

_add(_t("ts-path-03", "CWE-22", TS, r'''
async saveAttachment(<<idVar>>: string, originalName: string, data: Buffer) {
  const target = path.join(STORAGE_ROOT, '<<entity>>', originalName);
  <<noise>>
  await fs.promises.writeFile(target, data);
  return { path: target, size: data.length };
}
'''))
_add(_t("ts-path-03-safe", "NONE", TS, r'''
async saveAttachment(<<idVar>>: string, originalName: string, data: Buffer) {
  const ext = path.extname(originalName).toLowerCase().replace(/[^a-z0-9.]/g, '');
  const target = path.join(STORAGE_ROOT, '<<entity>>', `${randomUUID()}${ext}`);
  <<noise>>
  await fs.promises.writeFile(target, data);
  return { path: target, size: data.length };
}
''', pair="CWE-22"))

# ===========================================================================
# CWE-639 BOLA / IDOR
# ===========================================================================
_add(_t("ts-idor-01", "CWE-639", TS, r'''
@UseGuards(JwtAuthGuard)
@Get(':<<idVar>>')
async findOne(@Param('<<idVar>>') <<idVar>>: string, @Req() req) {
  <<noise>>
  const <<entity_s>> = await this.<<entity_s>>Repository.findOne({ where: { id: <<idVar>> } });
  if (!<<entity_s>>) throw new NotFoundException();
  return <<entity_s>>;
}
'''))
_add(_t("ts-idor-01-safe", "NONE", TS, r'''
@UseGuards(JwtAuthGuard)
@Get(':<<idVar>>')
async findOne(@Param('<<idVar>>') <<idVar>>: string, @Req() req) {
  <<noise>>
  const <<entity_s>> = await this.<<entity_s>>Repository.findOne({
    where: { id: <<idVar>>, ownerId: req.user.id },
  });
  if (!<<entity_s>>) throw new NotFoundException();
  return <<entity_s>>;
}
''', pair="CWE-639"))

_add(_t("ts-idor-02", "CWE-639", TS, r'''
@UseGuards(AuthGuard('jwt'))
@Delete(':id')
async remove(@Param('id', ParseIntPipe) id: number, @CurrentUser() user: JwtPayload) {
  <<noise>>
  await this.prisma.<<entity_s>>.delete({ where: { id } });
  return { deleted: true };
}
'''))
_add(_t("ts-idor-02-safe", "NONE", TS, r'''
@UseGuards(AuthGuard('jwt'))
@Delete(':id')
async remove(@Param('id', ParseIntPipe) id: number, @CurrentUser() user: JwtPayload) {
  const <<entity_s>> = await this.prisma.<<entity_s>>.findUnique({ where: { id } });
  if (!<<entity_s>> || <<entity_s>>.userId !== user.sub) {
    throw new ForbiddenException();
  }
  <<noise>>
  await this.prisma.<<entity_s>>.delete({ where: { id } });
  return { deleted: true };
}
''', pair="CWE-639"))

_add(_t("js-idor-03", "CWE-639", JS, r'''
router.get('/<<entity>>/:<<idVar>>', authenticate, async (req, res) => {
  <<noise>>
  const doc = await <<Entity>>.findById(req.params.<<idVar>>).lean();
  if (!doc) {
    return res.status(404).json({ error: 'not found' });
  }
  res.json(doc);
});
'''))
_add(_t("js-idor-03-safe", "NONE", JS, r'''
router.get('/<<entity>>/:<<idVar>>', authenticate, async (req, res) => {
  <<noise>>
  const doc = await <<Entity>>.findOne({ _id: req.params.<<idVar>>, owner: req.user.id }).lean();
  if (!doc) {
    return res.status(404).json({ error: 'not found' });
  }
  res.json(doc);
});
''', pair="CWE-639"))

_add(_t("ts-idor-04", "CWE-639", TS, r'''
async update<<Field>>(userId: string, <<idVar>>: string, value: string) {
  const <<entity_s>> = await this.<<entity_s>>Repo.findOneBy({ id: <<idVar>> });
  if (!<<entity_s>>) {
    throw new NotFoundException(`<<Entity>> ${<<idVar>>} not found`);
  }
  <<noise>>
  <<entity_s>>.<<field>> = value;
  return this.<<entity_s>>Repo.save(<<entity_s>>);
}
'''))
_add(_t("ts-idor-04-safe", "NONE", TS, r'''
async update<<Field>>(userId: string, <<idVar>>: string, value: string) {
  const <<entity_s>> = await this.<<entity_s>>Repo.findOneBy({ id: <<idVar>>, owner: { id: userId } });
  if (!<<entity_s>>) {
    throw new NotFoundException(`<<Entity>> ${<<idVar>>} not found`);
  }
  <<noise>>
  <<entity_s>>.<<field>> = value;
  return this.<<entity_s>>Repo.save(<<entity_s>>);
}
''', pair="CWE-639"))

# ===========================================================================
# CWE-285 Autorización a nivel de función
# ===========================================================================
_add(_t("ts-authz-01", "CWE-285", TS, r'''
@UseGuards(JwtAuthGuard)
@Delete('admin/<<entity>>/:id')
async purge(@Param('id') id: string) {
  <<noise>>
  await this.<<entity_s>>Service.hardDelete(id);
  return { status: 'purged' };
}
'''))
_add(_t("ts-authz-01-safe", "NONE", TS, r'''
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles(Role.Admin)
@Delete('admin/<<entity>>/:id')
async purge(@Param('id') id: string) {
  <<noise>>
  await this.<<entity_s>>Service.hardDelete(id);
  return { status: 'purged' };
}
''', pair="CWE-285"))

_add(_t("ts-authz-02", "CWE-285", TS, r'''
@UseGuards(JwtAuthGuard)
@Patch('users/:id/role')
async changeRole(@Param('id') id: string, @Body() dto: ChangeRoleDto) {
  <<noise>>
  const user = await this.usersService.setRole(id, dto.role);
  this.logger.log(`role of ${id} changed to ${dto.role}`);
  return user;
}
'''))
_add(_t("ts-authz-02-safe", "NONE", TS, r'''
@UseGuards(JwtAuthGuard)
@Patch('users/:id/role')
async changeRole(@Param('id') id: string, @Body() dto: ChangeRoleDto, @Req() req) {
  if (!req.user.roles?.includes('admin')) {
    throw new ForbiddenException('admin role required');
  }
  <<noise>>
  const user = await this.usersService.setRole(id, dto.role);
  this.logger.log(`role of ${id} changed to ${dto.role}`);
  return user;
}
''', pair="CWE-285"))

_add(_t("js-authz-03", "CWE-285", JS, r'''
router.post('/admin/<<entity>>/export', requireAuth, async (req, res) => {
  <<noise>>
  const rows = await <<Entity>>.findAll({ raw: true });
  const csv = toCsv(rows);
  res.attachment('<<entity>>.csv');
  res.send(csv);
});
'''))
_add(_t("js-authz-03-safe", "NONE", JS, r'''
router.post('/admin/<<entity>>/export', requireAuth, requireRole('admin'), async (req, res) => {
  <<noise>>
  const rows = await <<Entity>>.findAll({ raw: true });
  const csv = toCsv(rows);
  res.attachment('<<entity>>.csv');
  res.send(csv);
});
''', pair="CWE-285"))

# ===========================================================================
# CWE-915 Mass assignment
# ===========================================================================
_add(_t("ts-mass-01", "CWE-915", TS, r'''
async update(<<idVar>>: string, body: any, userId: string) {
  const <<entity_s>> = await this.repo.findOneByOrFail({ id: <<idVar>>, ownerId: userId });
  Object.assign(<<entity_s>>, body);
  <<noise>>
  return this.repo.save(<<entity_s>>);
}
'''))
_add(_t("ts-mass-01-safe", "NONE", TS, r'''
async update(<<idVar>>: string, dto: Update<<Entity>>Dto, userId: string) {
  const <<entity_s>> = await this.repo.findOneByOrFail({ id: <<idVar>>, ownerId: userId });
  <<entity_s>>.<<field>> = dto.<<field>> ?? <<entity_s>>.<<field>>;
  <<entity_s>>.description = dto.description ?? <<entity_s>>.description;
  <<noise>>
  return this.repo.save(<<entity_s>>);
}
''', pair="CWE-915"))

_add(_t("js-mass-02", "CWE-915", JS, r'''
router.put('/profile', authenticate, async (req, res) => {
  <<noise>>
  await User.update(req.body, { where: { id: req.user.id } });
  const user = await User.findByPk(req.user.id);
  res.json(user);
});
'''))
_add(_t("js-mass-02-safe", "NONE", JS, r'''
router.put('/profile', authenticate, async (req, res) => {
  const { displayName, <<field>>, avatarUrl } = req.body;
  <<noise>>
  await User.update({ displayName, <<field>>, avatarUrl }, { where: { id: req.user.id } });
  const user = await User.findByPk(req.user.id);
  res.json(user);
});
''', pair="CWE-915"))

_add(_t("ts-mass-03", "CWE-915", TS, r'''
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  <<noise>>
  app.setGlobalPrefix('api');
  await app.listen(<<port>>);
}
'''))
_add(_t("ts-mass-03-safe", "NONE", TS, r'''
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));
  <<noise>>
  app.setGlobalPrefix('api');
  await app.listen(<<port>>);
}
''', pair="CWE-915"))
_add(_t("ts-mass-04", "CWE-915", TS, r'''
@UseGuards(JwtAuthGuard)
@Patch('me')
async updateMe(@Req() req, @Body() body: Record<string, unknown>) {
  <<noise>>
  await this.usersRepository.update(req.user.id, body);
  return this.usersRepository.findOneBy({ id: req.user.id });
}
'''))
_add(_t("ts-mass-04-safe", "NONE", TS, r'''
@UseGuards(JwtAuthGuard)
@Patch('me')
async updateMe(@Req() req, @Body() dto: UpdateProfileDto) {
  <<noise>>
  await this.usersRepository.update(req.user.id, {
    displayName: dto.displayName,
    <<field>>: dto.<<field>>,
  });
  return this.usersRepository.findOneBy({ id: req.user.id });
}
''', pair="CWE-915"))

# ===========================================================================
# CWE-798 Secretos embebidos
# ===========================================================================
_add(_t("ts-secret-01", "CWE-798", TS, r'''
@Module({
  imports: [
    UsersModule,
    PassportModule,
    JwtModule.register({
      secret: '<<secret>>',
      signOptions: { expiresIn: '1h' },
    }),
  ],
  providers: [AuthService, JwtStrategy],
  controllers: [AuthController],
})
'''))
_add(_t("ts-secret-01-safe", "NONE", TS, r'''
@Module({
  imports: [
    UsersModule,
    PassportModule,
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        secret: config.getOrThrow<string>('JWT_SECRET'),
        signOptions: { expiresIn: '1h' },
      }),
    }),
  ],
  providers: [AuthService, JwtStrategy],
  controllers: [AuthController],
})
''', pair="CWE-798"))

_add(_t("ts-secret-02", "CWE-798", TS, r'''
TypeOrmModule.forRoot({
  type: 'postgres',
  host: 'postgres',
  port: 5432,
  username: 'app',
  password: '<<password>>',
  database: '<<db>>',
  autoLoadEntities: true,
  synchronize: false,
}),
'''))
_add(_t("ts-secret-02-safe", "NONE", TS, r'''
TypeOrmModule.forRootAsync({
  inject: [ConfigService],
  useFactory: (config: ConfigService) => ({
    type: 'postgres',
    host: config.get('DB_HOST'),
    port: config.get<number>('DB_PORT', 5432),
    username: config.get('DB_USER'),
    password: config.get('DB_PASSWORD'),
    database: config.get('DB_NAME', '<<db>>'),
    autoLoadEntities: true,
    synchronize: false,
  }),
}),
''', pair="CWE-798"))

_add(_t("js-secret-03", "CWE-798", JS, r'''
function signAccessToken(user) {
  <<noise>>
  return jwt.sign(
    { sub: user.id, role: user.role },
    '<<secret>>',
    { expiresIn: '30m', algorithm: 'HS256' }
  );
}
'''))
_add(_t("js-secret-03-safe", "NONE", JS, r'''
function signAccessToken(user) {
  <<noise>>
  return jwt.sign(
    { sub: user.id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '30m', algorithm: 'HS256' }
  );
}
''', pair="CWE-798"))
_add(_t("js-secret-04", "CWE-798", JS, r'''
const pool = mysql.createPool({
  host: process.env.DB_HOST || 'mysql',
  user: 'root',
  password: '<<secret>>',
  database: '<<db>>',
  waitForConnections: true,
  connectionLimit: 10,
});
'''))
_add(_t("js-secret-04-safe", "NONE", JS, r'''
const pool = mysql.createPool({
  host: process.env.DB_HOST || 'mysql',
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || '<<db>>',
  waitForConnections: true,
  connectionLimit: 10,
});
''', pair="CWE-798"))

# ===========================================================================
# CWE-287 Autenticación incorrecta
# ===========================================================================
_add(_t("js-authn-01", "CWE-287", JS, r'''
function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');
  const payload = jwt.decode(token);
  if (!payload) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  <<noise>>
  req.user = { id: payload.sub, role: payload.role };
  next();
}
'''))
_add(_t("js-authn-01-safe", "NONE", JS, r'''
function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    <<noise>>
    req.user = { id: payload.sub, role: payload.role };
    next();
  } catch (e) {
    return res.status(401).json({ error: 'unauthorized' });
  }
}
''', pair="CWE-287"))

_add(_t("ts-authn-02", "CWE-287", TS, r'''
@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(config: ConfigService) {
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: true,
      secretOrKey: config.get('JWT_SECRET'),
      algorithms: ['HS256', 'none'],
    });
  }
}
'''))
_add(_t("ts-authn-02-safe", "NONE", TS, r'''
@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(config: ConfigService) {
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: false,
      secretOrKey: config.get('JWT_SECRET'),
      algorithms: ['HS256'],
    });
  }
}
''', pair="CWE-287"))

_add(_t("ts-authn-03", "CWE-287", TS, r'''
async validateUser(<<field>>: string, password: string) {
  const user = await this.usersService.findBy<<Field>>(<<field>>);
  <<noise>>
  if (user && user.password === password) {
    const { password: _, ...result } = user;
    return result;
  }
  return null;
}
'''))
_add(_t("ts-authn-03-safe", "NONE", TS, r'''
async validateUser(<<field>>: string, password: string) {
  const user = await this.usersService.findBy<<Field>>(<<field>>);
  <<noise>>
  if (user && (await bcrypt.compare(password, user.passwordHash))) {
    const { passwordHash: _, ...result } = user;
    return result;
  }
  return null;
}
''', pair="CWE-287"))

# ===========================================================================
# CWE-16 Configuración incorrecta
# ===========================================================================
_add(_t("ts-config-01", "CWE-16", TS, r'''
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.enableCors({ origin: '*', credentials: true });
  <<noise>>
  app.useGlobalPipes(new ValidationPipe({ whitelist: true }));
  await app.listen(process.env.PORT ?? <<port>>);
}
'''))
_add(_t("ts-config-01-safe", "NONE", TS, r'''
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.use(helmet());
  app.enableCors({ origin: process.env.CORS_ORIGINS?.split(',') ?? [], credentials: true });
  <<noise>>
  app.useGlobalPipes(new ValidationPipe({ whitelist: true }));
  await app.listen(process.env.PORT ?? <<port>>);
}
''', pair="CWE-16"))

_add(_t("js-config-02", "CWE-16", JS, r'''
const app = express();
app.enable('x-powered-by');
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use('/api/<<entity>>', <<entity_s>>Router);
app.listen(<<port>>, () => logger.info('listening on <<port>>'));
'''))
_add(_t("js-config-02-safe", "NONE", JS, r'''
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
app.use(express.json());
app.use('/api/<<entity>>', <<entity_s>>Router);
app.listen(<<port>>, () => logger.info('listening on <<port>>'));
''', pair="CWE-16"))

# ===========================================================================
# CWE-918 SSRF
# ===========================================================================
_add(_t("ts-ssrf-01", "CWE-918", TS, r'''
@Post('webhooks/test')
async testWebhook(@Body('url') url: string) {
  <<noise>>
  const response = await firstValueFrom(this.httpService.get(url, { timeout: 5000 }));
  return { status: response.status, body: response.data };
}
'''))
_add(_t("ts-ssrf-01-safe", "NONE", TS, r'''
@Post('webhooks/test')
async testWebhook(@Body('url') url: string) {
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' || !this.allowedHosts.has(parsed.hostname)) {
    throw new BadRequestException('host not allowed');
  }
  <<noise>>
  const response = await firstValueFrom(this.httpService.get(parsed.toString(), { timeout: 5000 }));
  return { status: response.status };
}
''', pair="CWE-918"))

_add(_t("js-ssrf-02", "CWE-918", JS, r'''
router.get('/preview', async (req, res) => {
  const target = req.query.url;
  <<noise>>
  const response = await fetch(target);
  const html = await response.text();
  res.json({ title: extractTitle(html), length: html.length });
});
'''))
_add(_t("js-ssrf-02-safe", "NONE", JS, r'''
router.get('/preview', async (req, res) => {
  const target = new URL(req.query.url);
  if (!['https:'].includes(target.protocol) || !ALLOWED_DOMAINS.includes(target.hostname)) {
    return res.status(400).json({ error: 'domain not allowed' });
  }
  <<noise>>
  const response = await fetch(target.toString(), { redirect: 'error' });
  const html = await response.text();
  res.json({ title: extractTitle(html), length: html.length });
});
''', pair="CWE-918"))

_add(_t("ts-ssrf-03", "CWE-918", TS, r'''
async importAvatar(userId: string, imageUrl: string): Promise<string> {
  <<noise>>
  const { data } = await axios.get<ArrayBuffer>(imageUrl, { responseType: 'arraybuffer' });
  const key = `avatars/${userId}.png`;
  await this.storage.put(key, Buffer.from(data));
  return key;
}
'''))
_add(_t("ts-ssrf-03-safe", "NONE", TS, r'''
async importAvatar(userId: string, imageUrl: string): Promise<string> {
  const { hostname, protocol } = new URL(imageUrl);
  if (protocol !== 'https:' || !AVATAR_CDN_HOSTS.includes(hostname)) {
    throw new BadRequestException('unsupported image host');
  }
  <<noise>>
  const { data } = await axios.get<ArrayBuffer>(imageUrl, { responseType: 'arraybuffer', maxRedirects: 0 });
  const key = `avatars/${userId}.png`;
  await this.storage.put(key, Buffer.from(data));
  return key;
}
''', pair="CWE-918"))

# ===========================================================================
# CWE-327 Criptografía débil
# ===========================================================================
_add(_t("ts-crypto-01", "CWE-327", TS, r'''
hashPassword(plain: string): string {
  <<noise>>
  return createHash('md5').update(plain).digest('hex');
}
'''))
_add(_t("ts-crypto-01-safe", "NONE", TS, r'''
async hashPassword(plain: string): Promise<string> {
  <<noise>>
  return bcrypt.hash(plain, 12);
}
''', pair="CWE-327"))

_add(_t("js-crypto-02", "CWE-327", JS, r'''
function generateResetToken() {
  let token = '';
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  for (let i = 0; i < 32; i++) {
    token += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  <<noise>>
  return token;
}
'''))
_add(_t("js-crypto-02-safe", "NONE", JS, r'''
function generateResetToken() {
  <<noise>>
  return crypto.randomBytes(32).toString('base64url');
}
''', pair="CWE-327"))

_add(_t("ts-crypto-03", "CWE-327", TS, r'''
encrypt<<Field>>(value: string): string {
  const key = Buffer.from(this.config.get<string>('ENC_KEY'), 'hex');
  const cipher = createCipheriv('aes-128-ecb', key, null);
  <<noise>>
  return Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]).toString('base64');
}
'''))
_add(_t("ts-crypto-03-safe", "NONE", TS, r'''
encrypt<<Field>>(value: string): string {
  const key = Buffer.from(this.config.get<string>('ENC_KEY'), 'hex');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  <<noise>>
  const enc = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64');
}
''', pair="CWE-327"))
_add(_t("js-crypto-04", "CWE-327", JS, r'''
function signPayload(payload) {
  const body = JSON.stringify(payload);
  <<noise>>
  const signature = crypto.createHash('sha1').update(body + process.env.SIGNING_KEY).digest('hex');
  return { body, signature };
}
'''))
_add(_t("js-crypto-04-safe", "NONE", JS, r'''
function signPayload(payload) {
  const body = JSON.stringify(payload);
  <<noise>>
  const signature = crypto.createHmac('sha256', process.env.SIGNING_KEY).update(body).digest('hex');
  return { body, signature };
}
''', pair="CWE-327"))

# ===========================================================================
# CWE-295 TLS
# ===========================================================================
_add(_t("ts-tls-01", "CWE-295", TS, r'''
async chargeCard(dto: ChargeDto) {
  const agent = new https.Agent({ rejectUnauthorized: false });
  <<noise>>
  const { data } = await axios.post('https://<<ext_host>>/v1/charges', dto, {
    httpsAgent: agent,
    headers: { Authorization: `Bearer ${this.apiKey}` },
  });
  return data;
}
'''))
_add(_t("ts-tls-01-safe", "NONE", TS, r'''
async chargeCard(dto: ChargeDto) {
  <<noise>>
  const { data } = await axios.post('https://<<ext_host>>/v1/charges', dto, {
    timeout: 10000,
    headers: { Authorization: `Bearer ${this.apiKey}` },
  });
  return data;
}
''', pair="CWE-295"))

_add(_t("js-tls-02", "CWE-295", JS, r'''
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

async function fetchRates(base) {
  <<noise>>
  const res = await fetch(`https://<<ext_host>>/latest?base=${encodeURIComponent(base)}`);
  return res.json();
}
'''))
_add(_t("js-tls-02-safe", "NONE", JS, r'''
const caBundle = fs.readFileSync(process.env.PARTNER_CA_PATH);
const agent = new https.Agent({ ca: caBundle });

async function fetchRates(base) {
  <<noise>>
  const res = await fetch(`https://<<ext_host>>/latest?base=${encodeURIComponent(base)}`, { agent });
  return res.json();
}
''', pair="CWE-295"))

_add(_t("ts-tls-03", "CWE-295", TS, r'''
async notifyPartner(<<entity_s>>: <<Entity>>): Promise<void> {
  <<noise>>
  await firstValueFrom(
    this.httpService.post('http://<<ext_host>>/api/<<entity>>/events', {
      id: <<entity_s>>.id,
      token: this.partnerToken,
    }),
  );
}
'''))
_add(_t("ts-tls-03-safe", "NONE", TS, r'''
async notifyPartner(<<entity_s>>: <<Entity>>): Promise<void> {
  <<noise>>
  await firstValueFrom(
    this.httpService.post('https://<<ext_host>>/api/<<entity>>/events', {
      id: <<entity_s>>.id,
      token: this.partnerToken,
    }),
  );
}
''', pair="CWE-295"))

# ===========================================================================
# CWE-502 Deserialización / eval
# ===========================================================================
_add(_t("js-deser-01", "CWE-502", JS, r'''
router.post('/rules/evaluate', (req, res) => {
  const { expression, context } = req.body;
  <<noise>>
  const result = eval(expression);
  res.json({ result, context });
});
'''))
_add(_t("js-deser-01-safe", "NONE", JS, r'''
router.post('/rules/evaluate', (req, res) => {
  const { expression, context } = req.body;
  <<noise>>
  const result = rulesEngine.evaluate(expressionParser.parse(expression), context);
  res.json({ result, context });
});
''', pair="CWE-502"))

_add(_t("js-deser-02", "CWE-502", JS, r'''
router.get('/session/restore', (req, res) => {
  const raw = Buffer.from(req.cookies.prefs || '', 'base64').toString();
  <<noise>>
  const prefs = serialize.unserialize(raw);
  res.json({ theme: prefs.theme, lang: prefs.lang });
});
'''))
_add(_t("js-deser-02-safe", "NONE", JS, r'''
router.get('/session/restore', (req, res) => {
  const raw = Buffer.from(req.cookies.prefs || '', 'base64').toString();
  <<noise>>
  const prefs = prefsSchema.parse(JSON.parse(raw));
  res.json({ theme: prefs.theme, lang: prefs.lang });
});
''', pair="CWE-502"))

_add(_t("ts-deser-03", "CWE-502", TS, r'''
@Post('formula')
computeFormula(@Body() dto: FormulaDto) {
  <<noise>>
  const fn = new Function('price', 'qty', `return ${dto.formula};`);
  return { total: fn(dto.price, dto.qty) };
}
'''))
_add(_t("ts-deser-03-safe", "NONE", TS, r'''
@Post('formula')
computeFormula(@Body() dto: FormulaDto) {
  const strategy = PRICING_STRATEGIES[dto.strategy];
  if (!strategy) throw new BadRequestException('unknown strategy');
  <<noise>>
  return { total: strategy(dto.price, dto.qty) };
}
''', pair="CWE-502"))
_add(_t("ts-deser-04", "CWE-502", TS, r'''
async runTransform(script: string, record: Record<string, unknown>) {
  <<noise>>
  const sandbox = { record, result: null };
  vm.createContext(sandbox);
  vm.runInContext(script, sandbox);
  return sandbox.result;
}
'''))

# ===========================================================================
# CWE-532 Información sensible en logs
# ===========================================================================
_add(_t("ts-log-01", "CWE-532", TS, r'''
@Post('login')
async login(@Body() dto: LoginDto) {
  this.logger.log(`login attempt ${dto.<<field>>} password=${dto.password}`);
  <<noise>>
  return this.authService.login(dto);
}
'''))
_add(_t("ts-log-01-safe", "NONE", TS, r'''
@Post('login')
async login(@Body() dto: LoginDto) {
  this.logger.log(`login attempt for ${dto.<<field>>}`);
  <<noise>>
  return this.authService.login(dto);
}
''', pair="CWE-532"))

_add(_t("js-log-02", "CWE-532", JS, r'''
function requestLogger(req, res, next) {
  logger.info('incoming request', {
    method: req.method,
    url: req.originalUrl,
    headers: req.headers,
    body: req.body,
  });
  <<noise>>
  next();
}
'''))
_add(_t("js-log-02-safe", "NONE", JS, r'''
function requestLogger(req, res, next) {
  logger.info('incoming request', {
    method: req.method,
    url: req.originalUrl,
    requestId: req.headers['x-request-id'],
    userAgent: req.headers['user-agent'],
  });
  <<noise>>
  next();
}
''', pair="CWE-532"))

_add(_t("ts-log-03", "CWE-532", TS, r'''
async issueTokens(user: User) {
  const accessToken = await this.jwtService.signAsync({ sub: user.id });
  const refreshToken = await this.jwtService.signAsync({ sub: user.id }, { expiresIn: '7d' });
  <<noise>>
  this.logger.debug(`tokens issued for ${user.id}: access=${accessToken} refresh=${refreshToken}`);
  return { accessToken, refreshToken };
}
'''))
_add(_t("ts-log-03-safe", "NONE", TS, r'''
async issueTokens(user: User) {
  const accessToken = await this.jwtService.signAsync({ sub: user.id });
  const refreshToken = await this.jwtService.signAsync({ sub: user.id }, { expiresIn: '7d' });
  <<noise>>
  this.logger.debug(`tokens issued for user ${user.id}`);
  return { accessToken, refreshToken };
}
''', pair="CWE-532"))

# ===========================================================================
# CWE-755 Manejo de excepciones
# ===========================================================================
_add(_t("ts-exc-01", "CWE-755", TS, r'''
@Injectable()
export class ApiKeyGuard implements CanActivate {
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest();
    try {
      return await this.apiKeys.isValid(req.headers['x-api-key']);
    } catch (e) {
      return true;
    }
  }
}
'''))
_add(_t("ts-exc-01-safe", "NONE", TS, r'''
@Injectable()
export class ApiKeyGuard implements CanActivate {
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest();
    try {
      return await this.apiKeys.isValid(req.headers['x-api-key']);
    } catch (e) {
      this.logger.error('api key validation failed', e);
      return false;
    }
  }
}
''', pair="CWE-755"))

_add(_t("js-exc-02", "CWE-755", JS, r'''
app.use((err, req, res, next) => {
  <<noise>>
  res.status(err.status || 500).json({
    error: err.message,
    stack: err.stack,
  });
});
'''))
_add(_t("js-exc-02-safe", "NONE", JS, r'''
app.use((err, req, res, next) => {
  logger.error('unhandled error', { message: err.message, stack: err.stack, path: req.path });
  <<noise>>
  res.status(err.status || 500).json({
    error: err.expose ? err.message : 'Internal Server Error',
  });
});
''', pair="CWE-755"))

_add(_t("ts-exc-03", "CWE-755", TS, r'''
async checkout(cartId: string, userId: string) {
  const cart = await this.carts.findForUser(cartId, userId);
  try {
    await this.payments.charge(userId, cart.total);
  } catch (err) {
    this.logger.warn(`payment failed for cart ${cartId}`);
  }
  <<noise>>
  return this.orders.createFromCart(cart);
}
'''))
_add(_t("ts-exc-03-safe", "NONE", TS, r'''
async checkout(cartId: string, userId: string) {
  const cart = await this.carts.findForUser(cartId, userId);
  try {
    await this.payments.charge(userId, cart.total);
  } catch (err) {
    this.logger.warn(`payment failed for cart ${cartId}`);
    throw new PaymentRequiredException('payment declined');
  }
  <<noise>>
  return this.orders.createFromCart(cart);
}
''', pair="CWE-755"))

# ===========================================================================
# CWE-770 Consumo de recursos sin límite
# ===========================================================================
_add(_t("ts-rate-01", "CWE-770", TS, r'''
@Get()
async list(@Query('page') page = 1, @Query('limit') limit = 20) {
  <<noise>>
  const [items, total] = await this.<<entity_s>>Repository.findAndCount({
    skip: (page - 1) * limit,
    take: limit,
    order: { createdAt: 'DESC' },
  });
  return { items, total, page };
}
'''))
_add(_t("ts-rate-01-safe", "NONE", TS, r'''
@Get()
async list(@Query('page') page = 1, @Query('limit') limit = 20) {
  const take = Math.min(Math.max(Number(limit) || 20, 1), 100);
  <<noise>>
  const [items, total] = await this.<<entity_s>>Repository.findAndCount({
    skip: (Math.max(Number(page) || 1, 1) - 1) * take,
    take,
    order: { createdAt: 'DESC' },
  });
  return { items, total, page };
}
''', pair="CWE-770"))

_add(_t("js-rate-02", "CWE-770", JS, r'''
const app = express();
app.use(bodyParser.json({ limit: '500mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '500mb' }));
app.use('/api/<<entity>>', <<entity_s>>Routes);
'''))
_add(_t("js-rate-02-safe", "NONE", JS, r'''
const app = express();
app.use(bodyParser.json({ limit: '1mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '100kb' }));
app.use('/api/<<entity>>', <<entity_s>>Routes);
''', pair="CWE-770"))

_add(_t("js-rate-03", "CWE-770", JS, r'''
const upload = multer({ dest: 'uploads/' });

router.post('/<<entity>>/:id/attachments', authenticate, upload.array('files'), async (req, res) => {
  <<noise>>
  const saved = await attachmentService.register(req.params.id, req.files);
  res.status(201).json(saved);
});
'''))
_add(_t("js-rate-03-safe", "NONE", JS, r'''
const upload = multer({
  dest: 'uploads/',
  limits: { fileSize: 5 * 1024 * 1024, files: 5 },
});

router.post('/<<entity>>/:id/attachments', authenticate, upload.array('files', 5), async (req, res) => {
  <<noise>>
  const saved = await attachmentService.register(req.params.id, req.files);
  res.status(201).json(saved);
});
''', pair="CWE-770"))

# ===========================================================================
# NONE genéricas
# ===========================================================================
_add(_t("ts-gen-01", "NONE", TS, r'''
@Module({
  imports: [TypeOrmModule.forFeature([<<Entity>>]), HttpModule],
  controllers: [<<Entities>>Controller],
  providers: [<<Entities>>Service, <<Entity>>Mapper],
  exports: [<<Entities>>Service],
})
export class <<Entities>>Module {}
'''))
_add(_t("ts-gen-02", "NONE", TS, r'''
export class Create<<Entity>>Dto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  <<field>>: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsInt()
  @Min(0)
  quantity: number;
}
'''))
_add(_t("ts-gen-03", "NONE", TS, r'''
@Controller('health')
export class HealthController {
  constructor(private health: HealthCheckService, private db: TypeOrmHealthIndicator) {}

  @Get()
  @HealthCheck()
  check() {
    return this.health.check([() => this.db.pingCheck('database')]);
  }
}
'''))
_add(_t("ts-gen-04", "NONE", TS, r'''
toResponse(<<entity_s>>: <<Entity>>): <<Entity>>ResponseDto {
  return {
    id: <<entity_s>>.id,
    <<field>>: <<entity_s>>.<<field>>,
    createdAt: <<entity_s>>.createdAt.toISOString(),
    updatedAt: <<entity_s>>.updatedAt?.toISOString() ?? null,
  };
}
'''))
_add(_t("ts-gen-05", "NONE", TS, r'''
@Injectable()
export class LoggingInterceptor implements NestInterceptor {
  private readonly logger = new Logger(LoggingInterceptor.name);

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const req = context.switchToHttp().getRequest();
    const started = Date.now();
    return next.handle().pipe(
      tap(() => this.logger.log(`${req.method} ${req.route?.path} ${Date.now() - started}ms`)),
    );
  }
}
'''))
_add(_t("ts-gen-06", "NONE", TS, r'''
@Injectable()
export class ParseSlugPipe implements PipeTransform<string, string> {
  transform(value: string): string {
    const slug = value?.trim().toLowerCase();
    if (!slug || !/^[a-z0-9-]{3,64}$/.test(slug)) {
      throw new BadRequestException('invalid slug');
    }
    return slug;
  }
}
'''))
_add(_t("ts-gen-07", "NONE", TS, r'''
async create(dto: Create<<Entity>>Dto, ownerId: string): Promise<<<Entity>>> {
  const <<entity_s>> = this.<<entity_s>>Repository.create({
    <<field>>: dto.<<field>>,
    description: dto.description,
    owner: { id: ownerId },
  });
  <<noise>>
  return this.<<entity_s>>Repository.save(<<entity_s>>);
}
'''))
_add(_t("ts-gen-08", "NONE", TS, r'''
@Entity('<<entity>>')
export class <<Entity>> {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ length: 120 })
  <<field>>: string;

  @ManyToOne(() => User, { nullable: false })
  owner: User;

  @CreateDateColumn()
  createdAt: Date;
}
'''))
_add(_t("ts-gen-09", "NONE", TS, r'''
@Catch(HttpException)
export class HttpExceptionFilter implements ExceptionFilter {
  catch(exception: HttpException, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const status = exception.getStatus();
    response.status(status).json({
      statusCode: status,
      message: exception.message,
      timestamp: new Date().toISOString(),
    });
  }
}
'''))
_add(_t("ts-gen-10", "NONE", TS, r'''
@UseGuards(JwtAuthGuard)
@Get('rates')
async getRates() {
  <<noise>>
  const { data } = await firstValueFrom(
    this.httpService.get('https://<<ext_host>>/v1/latest', { timeout: 3000 }),
  );
  return { base: data.base, rates: data.rates };
}
'''))
_add(_t("ts-gen-11", "NONE", TS, r'''
async register(dto: RegisterDto) {
  const exists = await this.usersService.findBy<<Field>>(dto.<<field>>);
  if (exists) {
    throw new ConflictException('already registered');
  }
  const passwordHash = await bcrypt.hash(dto.password, 12);
  <<noise>>
  const user = await this.usersService.create({ <<field>>: dto.<<field>>, passwordHash });
  this.logger.log(`user registered id=${user.id}`);
  return { id: user.id };
}
'''))
_add(_t("ts-gen-12", "NONE", TS, r'''
@OnEvent('<<entity_s>>.created')
async handle<<Entity>>Created(event: <<Entity>>CreatedEvent) {
  <<noise>>
  await this.notifications.send({
    userId: event.ownerId,
    template: '<<entity_s>>-created',
    data: { id: event.id },
  });
}
'''))
_add(_t("ts-gen-13", "NONE", TS, r'''
async syncInventory(sku: string): Promise<number> {
  try {
    const { data } = await firstValueFrom(this.httpService.get(`http://<<host>>:<<port>>/stock/${encodeURIComponent(sku)}`));
    return data.available;
  } catch (err) {
    this.logger.error(`inventory sync failed for ${sku}`, err.stack);
    throw new ServiceUnavailableException('inventory unavailable');
  }
}
'''))
_add(_t("ts-gen-14", "NONE", TS, r'''
describe('<<Entity>>Mapper', () => {
  const mapper = new <<Entity>>Mapper();

  it('maps entity to response dto', () => {
    const entity = { id: '1', <<field>>: 'abc', createdAt: new Date('2025-01-01') } as <<Entity>>;
    const dto = mapper.toResponse(entity);
    expect(dto.id).toBe('1');
    expect(dto.<<field>>).toBe('abc');
  });
});
'''))
_add(_t("ts-gen-15", "NONE", TS, r'''
export default registerAs('app', () => ({
  port: parseInt(process.env.PORT ?? '<<port>>', 10),
  env: process.env.NODE_ENV ?? 'development',
  <<svc>>Url: process.env.<<svc>>_URL,
  pageSize: parseInt(process.env.PAGE_SIZE ?? '<<num>>', 10),
}));
'''))
_add(_t("ts-gen-16", "NONE", TS, r'''
@Cron(CronExpression.EVERY_HOUR)
async expireStale<<Entities>>() {
  const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000);
  <<noise>>
  const result = await this.<<entity_s>>Repo.update(
    { status: 'pending', createdAt: LessThan(cutoff) },
    { status: 'expired' },
  );
  this.logger.log(`expired ${result.affected ?? 0} <<entity>>`);
}
'''))
_add(_t("ts-gen-17", "NONE", TS, r'''
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<Role[]>(ROLES_KEY, [context.getHandler(), context.getClass()]);
    if (!required) return true;
    const { user } = context.switchToHttp().getRequest();
    return required.some((role) => user?.roles?.includes(role));
  }
}
'''))
_add(_t("ts-gen-18", "NONE", TS, r'''
export function calculateTotals(lines: OrderLine[], taxRate: number) {
  const subtotal = lines.reduce((acc, l) => acc + l.unitPrice * l.quantity, 0);
  const tax = Math.round(subtotal * taxRate * 100) / 100;
  return {
    subtotal,
    tax,
    total: subtotal + tax,
  };
}
'''))
_add(_t("ts-gen-19", "NONE", TS, r'''
@Get('stats')
@UseGuards(JwtAuthGuard)
async stats(@Req() req) {
  <<noise>>
  const count = await this.<<entity_s>>Repository.count({ where: { ownerId: req.user.id } });
  return { count };
}
'''))
_add(_t("ts-gen-20", "NONE", TS, r'''
export const CurrentUser = createParamDecorator(
  (data: keyof JwtPayload | undefined, ctx: ExecutionContext) => {
    const request = ctx.switchToHttp().getRequest();
    const user = request.user as JwtPayload;
    return data ? user?.[data] : user;
  },
);
'''))
_add(_t("ts-gen-21", "NONE", TS, r'''
async publish<<Entity>>Event(<<entity_s>>: <<Entity>>) {
  <<noise>>
  await this.kafka.emit('<<entity>>.events', {
    key: <<entity_s>>.id,
    value: JSON.stringify({ type: 'UPDATED', id: <<entity_s>>.id, at: new Date().toISOString() }),
  });
}
'''))
_add(_t("ts-gen-22", "NONE", TS, r'''
async function bootstrap() {
  const app = await NestFactory.create(AppModule, { bufferLogs: true });
  app.useLogger(app.get(Logger));
  const config = new DocumentBuilder().setTitle('<<Entities>> API').setVersion('1.0').addBearerAuth().build();
  SwaggerModule.setup('docs', app, SwaggerModule.createDocument(app, config));
  app.enableShutdownHooks();
  await app.listen(<<port>>);
}
'''))
_add(_t("js-gen-01", "NONE", JS, r'''
router.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', uptime: process.uptime() });
  } catch (err) {
    logger.error('db health check failed', { message: err.message });
    res.status(503).json({ status: 'degraded' });
  }
});
'''))
_add(_t("js-gen-02", "NONE", JS, r'''
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(winston.format.timestamp(), winston.format.json()),
  defaultMeta: { service: '<<host>>' },
  transports: [new winston.transports.Console()],
});

module.exports = logger;
'''))
_add(_t("js-gen-03", "NONE", JS, r'''
const create<<Entity>>Schema = Joi.object({
  <<field>>: Joi.string().max(120).required(),
  quantity: Joi.number().integer().min(1).max(1000).required(),
  notes: Joi.string().max(500).allow(''),
});

function validate(schema) {
  return (req, res, next) => {
    const { error, value } = schema.validate(req.body, { stripUnknown: true });
    if (error) return res.status(400).json({ error: error.details[0].message });
    req.body = value;
    next();
  };
}
'''))
_add(_t("js-gen-04", "NONE", JS, r'''
router.post('/<<entity>>', authenticate, validate(create<<Entity>>Schema), async (req, res, next) => {
  try {
    <<noise>>
    const created = await <<entity_s>>Service.create({ ...req.body, ownerId: req.user.id });
    res.status(201).json(created);
  } catch (err) {
    next(err);
  }
});
'''))
_add(_t("js-gen-05", "NONE", JS, r'''
async function login(req, res) {
  const { <<field>>, password } = req.body;
  const user = await User.findOne({ where: { <<field>> } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    logger.warn('failed login', { <<field>> });
    return res.status(401).json({ error: 'invalid credentials' });
  }
  const token = jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '15m' });
  res.json({ token });
}
'''))
_add(_t("js-gen-06", "NONE", JS, r'''
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: <<num>>,
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/api/auth', limiter, authRouter);
'''))
_add(_t("js-gen-07", "NONE", JS, r'''
function formatCurrency(amount, currency = 'USD') {
  return new Intl.NumberFormat('en-US', { style: 'currency', currency }).format(amount);
}

function slugify(text) {
  return text.toString().toLowerCase().trim().replace(/\s+/g, '-').replace(/[^\w-]+/g, '');
}

module.exports = { formatCurrency, slugify };
'''))
_add(_t("js-gen-08", "NONE", JS, r'''
describe('GET /api/<<entity>>', () => {
  it('returns 401 without token', async () => {
    const res = await request(app).get('/api/<<entity>>');
    expect(res.status).toBe(401);
  });

  it('returns the list for an authenticated user', async () => {
    const res = await request(app).get('/api/<<entity>>').set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.items)).toBe(true);
  });
});
'''))
_add(_t("js-gen-09", "NONE", JS, r'''
async function processQueueMessage(message) {
  const payload = JSON.parse(message.content.toString());
  try {
    await <<entity_s>>Service.applyEvent(payload);
    channel.ack(message);
  } catch (err) {
    logger.error('event processing failed', { id: payload.id, error: err.message });
    channel.nack(message, false, false);
  }
}
'''))
_add(_t("js-gen-10", "NONE", JS, r'''
const <<entity_s>>Schema = new mongoose.Schema(
  {
    <<field>>: { type: String, required: true, maxlength: 120 },
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    status: { type: String, enum: ['draft', 'active', 'archived'], default: 'draft' },
  },
  { timestamps: true }
);

module.exports = mongoose.model('<<Entity>>', <<entity_s>>Schema);
'''))
_add(_t("js-gen-11", "NONE", JS, r'''
router.get('/me/<<entity>>', authenticate, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 20, 100);
  <<noise>>
  const items = await <<Entity>>.find({ owner: req.user.id }).sort({ createdAt: -1 }).limit(limit).lean();
  res.json({ items });
});
'''))
_add(_t("js-gen-12", "NONE", JS, r'''
async function getExchangeRate(from, to) {
  const url = `https://<<ext_host>>/v2/rates?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;
  <<noise>>
  const { data } = await axios.get(url, { timeout: 4000 });
  return data.rate;
}
'''))

# ###########################################################################
# Ampliación de diversidad (servicios Nest, resolvers GraphQL, Fastify, Koa,
# knex, Prisma, Mongoose, middlewares y helpers)
# ###########################################################################
GEN = "generic"

# ---------------- CWE-89 ----------------
_add(_t("js-sqli-10", "CWE-89", JS, r'''
router.get('/<<entity>>', async (ctx) => {
  const { <<field>>, order = 'created_at' } = ctx.query;
  <<noise>>
  const rows = await knex.raw(
    `select * from <<entity>> where <<field>> = '${<<field>>}' order by ${order} limit 100`
  );
  ctx.body = rows.rows;
});
''', framework=GEN))
_add(_t("js-sqli-10-safe", "NONE", JS, r'''
router.get('/<<entity>>', async (ctx) => {
  const { <<field>>, order = 'created_at' } = ctx.query;
  const column = ['created_at', 'updated_at'].includes(order) ? order : 'created_at';
  <<noise>>
  ctx.body = await knex('<<entity>>')
    .where({ <<field>> })
    .orderBy(column)
    .limit(100);
});
''', pair="CWE-89", framework=GEN))
_add(_t("ts-sqli-11", "CWE-89", TS, r'''
@Query(() => [<<Entity>>Type])
async <<entity>>ByTag(@Args('tag') tag: string) {
  <<noise>>
  return this.dataSource.manager.query(
    'SELECT p.* FROM <<entity>> p JOIN tags t ON t.<<entity_s>>_id = p.id WHERE t.name = "' + tag + '"',
  );
}
'''))
_add(_t("ts-sqli-11-safe", "NONE", TS, r'''
@Query(() => [<<Entity>>Type])
async <<entity>>ByTag(@Args('tag') tag: string) {
  <<noise>>
  return this.dataSource.manager.query(
    'SELECT p.* FROM <<entity>> p JOIN tags t ON t.<<entity_s>>_id = p.id WHERE t.name = ?',
    [tag],
  );
}
''', pair="CWE-89"))
_add(_t("js-sqli-12", "CWE-89", JS, r'''
fastify.get('/reports/<<entity>>', async (request, reply) => {
  const { from, to } = request.query;
  const client = await fastify.pg.connect();
  try {
    <<noise>>
    const { rows } = await client.query(
      "SELECT date_trunc('day', created_at) AS day, count(*) FROM <<entity>> WHERE created_at BETWEEN '" + from + "' AND '" + to + "' GROUP BY 1"
    );
    return rows;
  } finally {
    client.release();
  }
});
''', framework=GEN))
_add(_t("js-sqli-12-safe", "NONE", JS, r'''
fastify.get('/reports/<<entity>>', async (request, reply) => {
  const { from, to } = request.query;
  const client = await fastify.pg.connect();
  try {
    <<noise>>
    const { rows } = await client.query(
      "SELECT date_trunc('day', created_at) AS day, count(*) FROM <<entity>> WHERE created_at BETWEEN $1 AND $2 GROUP BY 1",
      [from, to]
    );
    return rows;
  } finally {
    client.release();
  }
});
''', pair="CWE-89", framework=GEN))

# ---------------- CWE-78 ----------------
_add(_t("js-cmdi-10", "CWE-78", JS, r'''
router.post('/convert', async (ctx) => {
  const { input, format } = ctx.request.body;
  <<noise>>
  const child = spawn(`ffmpeg -i /media/${input} /media/out.${format}`, { shell: true });
  const code = await new Promise((resolve) => child.on('close', resolve));
  ctx.body = { exitCode: code };
});
''', framework=GEN))
_add(_t("js-cmdi-10-safe", "NONE", JS, r'''
router.post('/convert', async (ctx) => {
  const { input, format } = ctx.request.body;
  ctx.assert(['mp4', 'webm', 'mp3'].includes(format), 400, 'unsupported format');
  <<noise>>
  const child = spawn('ffmpeg', ['-i', path.join('/media', path.basename(input)), `/media/out.${format}`]);
  const code = await new Promise((resolve) => child.on('close', resolve));
  ctx.body = { exitCode: code };
});
''', pair="CWE-78", framework=GEN))
_add(_t("ts-cmdi-11", "CWE-78", TS, r'''
@Process('clone-repo')
async handleClone(job: Job<{ repoUrl: string; branch: string }>) {
  const workdir = `/tmp/builds/${job.id}`;
  <<noise>>
  await execAsync(`git clone --depth 1 -b ${job.data.branch} ${job.data.repoUrl} ${workdir}`);
  this.logger.log(`cloned job ${job.id}`);
  return { workdir };
}
'''))
_add(_t("ts-cmdi-11-safe", "NONE", TS, r'''
@Process('clone-repo')
async handleClone(job: Job<{ repoUrl: string; branch: string }>) {
  const workdir = `/tmp/builds/${job.id}`;
  <<noise>>
  await execFileAsync('git', ['clone', '--depth', '1', '-b', job.data.branch, '--', job.data.repoUrl, workdir]);
  this.logger.log(`cloned job ${job.id}`);
  return { workdir };
}
''', pair="CWE-78"))
_add(_t("js-cmdi-12", "CWE-78", JS, r'''
function archive<<Entities>>(folderName, outName) {
  const cwd = path.join(EXPORT_ROOT, '<<entity>>');
  <<noise>>
  childProcess.execSync('zip -r ' + outName + '.zip ' + folderName, { cwd });
  return path.join(cwd, outName + '.zip');
}
''', framework=GEN))
_add(_t("js-cmdi-12-safe", "NONE", JS, r'''
async function archive<<Entities>>(folderName, outName) {
  const cwd = path.join(EXPORT_ROOT, '<<entity>>');
  const target = path.join(cwd, `${slugify(outName)}.zip`);
  <<noise>>
  const zip = new AdmZip();
  zip.addLocalFolder(path.join(cwd, path.basename(folderName)));
  await zip.writeZipPromise(target);
  return target;
}
''', pair="CWE-78", framework=GEN))

# ---------------- CWE-22 ----------------
_add(_t("js-path-10", "CWE-22", JS, r'''
router.get('/exports/download', async (ctx) => {
  const file = ctx.query.file;
  <<noise>>
  ctx.set('Content-Disposition', `attachment; filename="${file}"`);
  ctx.body = fs.createReadStream(path.join(EXPORT_DIR, file));
});
''', framework=GEN))
_add(_t("js-path-10-safe", "NONE", JS, r'''
router.get('/exports/download', async (ctx) => {
  const file = path.basename(String(ctx.query.file || ''));
  const full = path.resolve(EXPORT_DIR, file);
  ctx.assert(full.startsWith(path.resolve(EXPORT_DIR) + path.sep), 400);
  <<noise>>
  ctx.set('Content-Disposition', `attachment; filename="${file}"`);
  ctx.body = fs.createReadStream(full);
});
''', pair="CWE-22", framework=GEN))
_add(_t("ts-path-11", "CWE-22", TS, r'''
async removeUpload(userId: string, fileName: string): Promise<void> {
  const target = join(this.uploadRoot, userId, fileName);
  <<noise>>
  await unlink(target);
  this.logger.log(`upload removed for ${userId}`);
}
'''))
_add(_t("ts-path-11-safe", "NONE", TS, r'''
async removeUpload(userId: string, fileName: string): Promise<void> {
  const userDir = resolve(this.uploadRoot, userId);
  const target = resolve(userDir, fileName);
  if (relative(userDir, target).startsWith('..') || isAbsolute(relative(userDir, target))) {
    throw new BadRequestException('invalid file name');
  }
  <<noise>>
  await unlink(target);
  this.logger.log(`upload removed for ${userId}`);
}
''', pair="CWE-22"))
_add(_t("js-path-12", "CWE-22", JS, r'''
fastify.get('/templates/:lang/:name', async (request, reply) => {
  const { lang, name } = request.params;
  <<noise>>
  const html = fs.readFileSync(`./templates/${lang}/${name}.html`, 'utf8');
  reply.type('text/html').send(html);
});
''', framework=GEN))
_add(_t("js-path-12-safe", "NONE", JS, r'''
fastify.get('/templates/:lang/:name', async (request, reply) => {
  const { lang, name } = request.params;
  if (!SUPPORTED_LANGS.includes(lang) || !/^[a-z0-9_-]+$/.test(name)) {
    return reply.code(400).send({ error: 'invalid template' });
  }
  <<noise>>
  const html = fs.readFileSync(`./templates/${lang}/${name}.html`, 'utf8');
  reply.type('text/html').send(html);
});
''', pair="CWE-22", framework=GEN))

# ---------------- CWE-639 ----------------
_add(_t("ts-idor-10", "CWE-639", TS, r'''
@UseGuards(GqlAuthGuard)
@Query(() => <<Entity>>Type, { nullable: true })
async <<entity_s>>(@Args('id', { type: () => ID }) id: string, @Context() ctx) {
  <<noise>>
  return this.prisma.<<entity_s>>.findUnique({
    where: { id },
    include: { lines: true },
  });
}
'''))
_add(_t("ts-idor-10-safe", "NONE", TS, r'''
@UseGuards(GqlAuthGuard)
@Query(() => <<Entity>>Type, { nullable: true })
async <<entity_s>>(@Args('id', { type: () => ID }) id: string, @Context() ctx) {
  <<noise>>
  return this.prisma.<<entity_s>>.findFirst({
    where: { id, customerId: ctx.req.user.id },
    include: { lines: true },
  });
}
''', pair="CWE-639"))
_add(_t("js-idor-11", "CWE-639", JS, r'''
fastify.patch('/<<entity>>/:id/<<field>>', { preHandler: fastify.authenticate }, async (request, reply) => {
  const { value } = request.body;
  <<noise>>
  const updated = await prisma.<<entity_s>>.update({
    where: { id: Number(request.params.id) },
    data: { <<field>>: value },
  });
  return updated;
});
''', framework=GEN))
_add(_t("js-idor-11-safe", "NONE", JS, r'''
fastify.patch('/<<entity>>/:id/<<field>>', { preHandler: fastify.authenticate }, async (request, reply) => {
  const { value } = request.body;
  <<noise>>
  const result = await prisma.<<entity_s>>.updateMany({
    where: { id: Number(request.params.id), ownerId: request.user.sub },
    data: { <<field>>: value },
  });
  if (result.count === 0) return reply.code(404).send({ error: 'not found' });
  return { updated: true };
});
''', pair="CWE-639", framework=GEN))
_add(_t("ts-idor-12", "CWE-639", TS, r'''
async cancel(<<idVar>>: string, user: AuthUser): Promise<<<Entity>>Document> {
  <<noise>>
  const doc = await this.<<entity_s>>Model
    .findByIdAndUpdate(<<idVar>>, { status: 'cancelled', cancelledBy: user.id }, { new: true })
    .exec();
  if (!doc) throw new NotFoundException();
  return doc;
}
'''))
_add(_t("ts-idor-12-safe", "NONE", TS, r'''
async cancel(<<idVar>>: string, user: AuthUser): Promise<<<Entity>>Document> {
  <<noise>>
  const doc = await this.<<entity_s>>Model
    .findOneAndUpdate({ _id: <<idVar>>, owner: user.id }, { status: 'cancelled', cancelledBy: user.id }, { new: true })
    .exec();
  if (!doc) throw new NotFoundException();
  return doc;
}
''', pair="CWE-639"))

# ---------------- CWE-285 ----------------
_add(_t("ts-authz-10", "CWE-285", TS, r'''
@UseGuards(GqlAuthGuard)
@Mutation(() => Boolean)
async deactivateUser(@Args('userId') userId: string) {
  <<noise>>
  await this.usersService.deactivate(userId);
  await this.sessions.revokeAll(userId);
  return true;
}
'''))
_add(_t("ts-authz-10-safe", "NONE", TS, r'''
@UseGuards(GqlAuthGuard, GqlRolesGuard)
@Roles('admin')
@Mutation(() => Boolean)
async deactivateUser(@Args('userId') userId: string) {
  <<noise>>
  await this.usersService.deactivate(userId);
  await this.sessions.revokeAll(userId);
  return true;
}
''', pair="CWE-285"))
_add(_t("js-authz-11", "CWE-285", JS, r'''
router.post('/admin/refunds', requireAuth, async (ctx) => {
  const { paymentId, amount } = ctx.request.body;
  <<noise>>
  const refund = await paymentsClient.refund(paymentId, amount);
  ctx.status = 201;
  ctx.body = refund;
});
''', framework=GEN))
_add(_t("js-authz-11-safe", "NONE", JS, r'''
router.post('/admin/refunds', requireAuth, async (ctx) => {
  ctx.assert(ctx.state.user.roles.includes('finance-admin'), 403, 'forbidden');
  const { paymentId, amount } = ctx.request.body;
  <<noise>>
  const refund = await paymentsClient.refund(paymentId, amount);
  ctx.status = 201;
  ctx.body = refund;
});
''', pair="CWE-285", framework=GEN))
_add(_t("ts-authz-12", "CWE-285", TS, r'''
@UseGuards(JwtAuthGuard)
@Put('feature-flags/:key')
async setFlag(@Param('key') key: string, @Body() dto: SetFlagDto) {
  <<noise>>
  return this.flags.upsert(key, { enabled: dto.enabled, rollout: dto.rollout });
}
'''))
_add(_t("ts-authz-12-safe", "NONE", TS, r'''
@UseGuards(JwtAuthGuard, PoliciesGuard)
@CheckPolicies((ability: AppAbility) => ability.can(Action.Manage, 'FeatureFlag'))
@Put('feature-flags/:key')
async setFlag(@Param('key') key: string, @Body() dto: SetFlagDto) {
  <<noise>>
  return this.flags.upsert(key, { enabled: dto.enabled, rollout: dto.rollout });
}
''', pair="CWE-285"))

# ---------------- CWE-915 ----------------
_add(_t("js-mass-10", "CWE-915", JS, r'''
router.patch('/<<entity>>/:id', authenticate, async (req, res) => {
  <<noise>>
  const doc = await <<Entity>>.findOneAndUpdate(
    { _id: req.params.id, owner: req.user.id },
    req.body,
    { new: true }
  );
  if (!doc) return res.sendStatus(404);
  res.json(doc);
});
'''))
_add(_t("js-mass-10-safe", "NONE", JS, r'''
router.patch('/<<entity>>/:id', authenticate, async (req, res) => {
  const update = _.pick(req.body, ['<<field>>', 'notes', 'tags']);
  <<noise>>
  const doc = await <<Entity>>.findOneAndUpdate(
    { _id: req.params.id, owner: req.user.id },
    { $set: update },
    { new: true, runValidators: true }
  );
  if (!doc) return res.sendStatus(404);
  res.json(doc);
});
''', pair="CWE-915"))
_add(_t("ts-mass-11", "CWE-915", TS, r'''
async updateSettings(userId: string, body: Prisma.UserUpdateInput) {
  <<noise>>
  return this.prisma.user.update({
    where: { id: userId },
    data: body,
    select: { id: true, <<field>>: true, role: true },
  });
}
'''))
_add(_t("ts-mass-11-safe", "NONE", TS, r'''
async updateSettings(userId: string, dto: UpdateSettingsDto) {
  <<noise>>
  return this.prisma.user.update({
    where: { id: userId },
    data: { <<field>>: dto.<<field>>, locale: dto.locale, timezone: dto.timezone },
    select: { id: true, <<field>>: true, role: true },
  });
}
''', pair="CWE-915"))
_add(_t("ts-mass-12", "CWE-915", TS, r'''
async signUp(body: Record<string, any>) {
  const passwordHash = await bcrypt.hash(body.password, 12);
  <<noise>>
  const account = this.accountRepo.create({ ...body, passwordHash });
  await this.accountRepo.save(account);
  return { id: account.id };
}
'''))
_add(_t("ts-mass-12-safe", "NONE", TS, r'''
async signUp(dto: SignUpDto) {
  const passwordHash = await bcrypt.hash(dto.password, 12);
  <<noise>>
  const account = this.accountRepo.create({ <<field>>: dto.<<field>>, displayName: dto.displayName, passwordHash, role: 'customer' });
  await this.accountRepo.save(account);
  return { id: account.id };
}
''', pair="CWE-915"))

# ---------------- CWE-798 ----------------
_add(_t("js-secret-10", "CWE-798", JS, r'''
const partnerClient = axios.create({
  baseURL: 'https://<<ext_host>>/v2',
  timeout: 5000,
  headers: {
    'X-Api-Key': '<<secret>>',
    'Content-Type': 'application/json',
  },
});
''', framework=GEN))
_add(_t("js-secret-10-safe", "NONE", JS, r'''
const partnerClient = axios.create({
  baseURL: 'https://<<ext_host>>/v2',
  timeout: 5000,
  headers: {
    'X-Api-Key': process.env.PARTNER_API_KEY,
    'Content-Type': 'application/json',
  },
});
''', pair="CWE-798", framework=GEN))
_add(_t("ts-secret-11", "CWE-798", TS, r'''
@Module({
  imports: [
    MongooseModule.forRoot('mongodb://admin:<<password>>@mongo:27017/<<db>>?authSource=admin'),
    MongooseModule.forFeature([{ name: <<Entity>>.name, schema: <<Entity>>Schema }]),
  ],
  providers: [<<Entities>>Service],
})
'''))
_add(_t("ts-secret-11-safe", "NONE", TS, r'''
@Module({
  imports: [
    MongooseModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({ uri: config.getOrThrow<string>('MONGO_URI') }),
    }),
    MongooseModule.forFeature([{ name: <<Entity>>.name, schema: <<Entity>>Schema }]),
  ],
  providers: [<<Entities>>Service],
})
''', pair="CWE-798"))
_add(_t("ts-secret-12", "CWE-798", TS, r'''
@Injectable()
export class StorageService {
  private readonly s3 = new S3Client({
    region: 'us-east-1',
    credentials: {
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: '<<secret>>',
    },
  });
}
'''))
_add(_t("ts-secret-12-safe", "NONE", TS, r'''
@Injectable()
export class StorageService {
  private readonly s3: S3Client;

  constructor(config: ConfigService) {
    this.s3 = new S3Client({ region: config.get('AWS_REGION', 'us-east-1') });
  }
}
''', pair="CWE-798"))

# ---------------- CWE-287 ----------------
_add(_t("js-authn-10", "CWE-287", JS, r'''
async function auth(ctx, next) {
  const token = (ctx.get('Authorization') || '').split(' ')[1];
  ctx.assert(token, 401);
  const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
  <<noise>>
  ctx.state.user = { id: payload.sub, roles: payload.roles || [] };
  await next();
}
''', framework=GEN))
_add(_t("js-authn-10-safe", "NONE", JS, r'''
async function auth(ctx, next) {
  const token = (ctx.get('Authorization') || '').split(' ')[1];
  ctx.assert(token, 401);
  const { payload } = await jose.jwtVerify(token, JWKS, { issuer: ISSUER, audience: '<<host>>' });
  <<noise>>
  ctx.state.user = { id: payload.sub, roles: payload.roles || [] };
  await next();
}
''', pair="CWE-287", framework=GEN))
_add(_t("ts-authn-11", "CWE-287", TS, r'''
@Injectable()
export class InternalUserGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest();
    const userId = req.headers['x-user-id'];
    if (!userId) return false;
    req.user = { id: userId, roles: String(req.headers['x-user-roles'] ?? '').split(',') };
    return true;
  }
}
'''))
_add(_t("ts-authn-11-safe", "NONE", TS, r'''
@Injectable()
export class InternalUserGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest();
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) return false;
    req.user = await this.jwt.verifyAsync(token, { algorithms: ['RS256'] }).catch(() => null);
    return !!req.user;
  }
}
''', pair="CWE-287"))
_add(_t("js-authn-12", "CWE-287", JS, r'''
fastify.decorate('authenticate', async (request, reply) => {
  const token = request.headers.authorization?.slice(7);
  <<noise>>
  const payload = jwt.verify(token, process.env.JWT_SECRET, { ignoreExpiration: true });
  request.user = payload;
});
''', framework=GEN))
_add(_t("js-authn-12-safe", "NONE", JS, r'''
fastify.decorate('authenticate', async (request, reply) => {
  const token = request.headers.authorization?.slice(7);
  <<noise>>
  const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'], maxAge: '15m' });
  request.user = payload;
});
''', pair="CWE-287", framework=GEN))

# ---------------- CWE-16 ----------------
_add(_t("js-config-10", "CWE-16", JS, r'''
await fastify.register(require('@fastify/cors'), {
  origin: (origin, cb) => cb(null, true),
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
});
await fastify.register(<<entity_s>>Routes, { prefix: '/api/<<entity>>' });
''', framework=GEN))
_add(_t("js-config-10-safe", "NONE", JS, r'''
await fastify.register(require('@fastify/helmet'));
await fastify.register(require('@fastify/cors'), {
  origin: process.env.ALLOWED_ORIGINS.split(','),
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
});
await fastify.register(<<entity_s>>Routes, { prefix: '/api/<<entity>>' });
''', pair="CWE-16", framework=GEN))
_add(_t("js-config-11", "CWE-16", JS, r'''
app.use(session({
  name: 'sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: false, sameSite: 'none' },
}));
'''))
_add(_t("js-config-11-safe", "NONE", JS, r'''
app.set('trust proxy', 1);
app.use(session({
  name: 'sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax', maxAge: 30 * 60 * 1000 },
}));
''', pair="CWE-16"))
_add(_t("ts-config-12", "CWE-16", TS, r'''
GraphQLModule.forRoot<ApolloDriverConfig>({
  driver: ApolloDriver,
  autoSchemaFile: true,
  playground: true,
  introspection: true,
  debug: true,
  includeStacktraceInErrorResponses: true,
}),
'''))
_add(_t("ts-config-12-safe", "NONE", TS, r'''
GraphQLModule.forRoot<ApolloDriverConfig>({
  driver: ApolloDriver,
  autoSchemaFile: true,
  playground: process.env.NODE_ENV !== 'production',
  introspection: process.env.NODE_ENV !== 'production',
  includeStacktraceInErrorResponses: false,
}),
''', pair="CWE-16"))

# ---------------- CWE-918 ----------------
_add(_t("ts-ssrf-10", "CWE-918", TS, r'''
async deliver(subscription: WebhookSubscription, event: DomainEvent) {
  <<noise>>
  const res = await fetch(subscription.callbackUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(event),
  });
  return { delivered: res.ok, status: res.status, body: await res.text() };
}
'''))
_add(_t("ts-ssrf-10-safe", "NONE", TS, r'''
async deliver(subscription: WebhookSubscription, event: DomainEvent) {
  await this.urlPolicy.assertPublicHttps(subscription.callbackUrl);
  <<noise>>
  const res = await fetch(subscription.callbackUrl, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(event),
  });
  return { delivered: res.ok, status: res.status };
}
''', pair="CWE-918"))
_add(_t("js-ssrf-11", "CWE-918", JS, r'''
router.get('/proxy', async (ctx) => {
  <<noise>>
  const response = await got(ctx.query.target, { timeout: { request: 5000 } });
  ctx.type = response.headers['content-type'];
  ctx.body = response.body;
});
''', framework=GEN))
_add(_t("js-ssrf-11-safe", "NONE", JS, r'''
router.get('/proxy/:service', async (ctx) => {
  const base = UPSTREAMS[ctx.params.service];
  ctx.assert(base, 404);
  <<noise>>
  const response = await got(`${base}/public/status`, { timeout: { request: 5000 }, followRedirect: false });
  ctx.type = response.headers['content-type'];
  ctx.body = response.body;
});
''', pair="CWE-918", framework=GEN))
_add(_t("js-ssrf-12", "CWE-918", JS, r'''
async function checkDevice(req, res) {
  const { host, port } = req.body;
  <<noise>>
  const response = await fetch(`http://${host}:${port}/status`, { timeout: 3000 });
  res.json({ reachable: response.ok, payload: await response.json() });
}
'''))
_add(_t("js-ssrf-12-safe", "NONE", JS, r'''
async function checkDevice(req, res) {
  const device = await Device.findOne({ where: { id: req.body.deviceId, ownerId: req.user.id } });
  if (!device) return res.sendStatus(404);
  <<noise>>
  const response = await fetch(`https://${device.registeredHost}/status`, { timeout: 3000 });
  res.json({ reachable: response.ok });
}
''', pair="CWE-918"))

# ---------------- CWE-327 ----------------
_add(_t("js-crypto-10", "CWE-327", JS, r'''
userSchema.pre('save', function (next) {
  if (!this.isModified('password')) return next();
  <<noise>>
  this.password = crypto.createHash('sha1').update(this.password).digest('hex');
  next();
});
'''))
_add(_t("js-crypto-10-safe", "NONE", JS, r'''
userSchema.pre('save', async function () {
  if (!this.isModified('password')) return;
  <<noise>>
  this.password = await argon2.hash(this.password, { type: argon2.argon2id });
});
''', pair="CWE-327"))
_add(_t("js-crypto-11", "CWE-327", JS, r'''
function encryptCardToken(plain) {
  const key = crypto.createHash('md5').update(process.env.CARD_KEY).digest().subarray(0, 8);
  const cipher = crypto.createCipheriv('des-cbc', key, Buffer.alloc(8, 0));
  <<noise>>
  return cipher.update(plain, 'utf8', 'hex') + cipher.final('hex');
}
''', framework=GEN))
_add(_t("js-crypto-11-safe", "NONE", JS, r'''
function encryptCardToken(plain) {
  const key = Buffer.from(process.env.CARD_KEY, 'base64');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  <<noise>>
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
}
''', pair="CWE-327", framework=GEN))
_add(_t("ts-crypto-12", "CWE-327", TS, r'''
async sendLoginCode(userId: string): Promise<void> {
  const code = Math.floor(100000 + Math.random() * 900000).toString();
  <<noise>>
  await this.cache.set(`otp:${userId}`, code, 300);
  await this.sms.send(userId, `Your code is ${code}`);
}
'''))
_add(_t("ts-crypto-12-safe", "NONE", TS, r'''
async sendLoginCode(userId: string): Promise<void> {
  const code = randomInt(100000, 1000000).toString();
  <<noise>>
  await this.cache.set(`otp:${userId}`, await bcrypt.hash(code, 10), 300);
  await this.sms.send(userId, `Your code is ${code}`);
}
''', pair="CWE-327"))

# ---------------- CWE-295 ----------------
_add(_t("ts-tls-10", "CWE-295", TS, r'''
@Module({
  imports: [
    HttpModule.register({
      baseURL: 'https://<<ext_host>>',
      timeout: 5000,
      httpsAgent: new https.Agent({ rejectUnauthorized: false }),
    }),
  ],
  providers: [PartnerClient],
})
'''))
_add(_t("ts-tls-10-safe", "NONE", TS, r'''
@Module({
  imports: [
    HttpModule.register({
      baseURL: 'https://<<ext_host>>',
      timeout: 5000,
      maxRedirects: 2,
    }),
  ],
  providers: [PartnerClient],
})
''', pair="CWE-295"))
_add(_t("js-tls-11", "CWE-295", JS, r'''
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: 587,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  tls: { rejectUnauthorized: false },
});
''', framework=GEN))
_add(_t("js-tls-11-safe", "NONE", JS, r'''
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: 587,
  requireTLS: true,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  tls: { minVersion: 'TLSv1.2' },
});
''', pair="CWE-295", framework=GEN))
_add(_t("js-tls-12", "CWE-295", JS, r'''
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  ssl: { rejectUnauthorized: false },
});

module.exports = { query: (text, params) => pool.query(text, params) };
''', framework=GEN))
_add(_t("js-tls-12-safe", "NONE", JS, r'''
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  ssl: { ca: fs.readFileSync('/etc/ssl/certs/rds-ca.pem').toString() },
});

module.exports = { query: (text, params) => pool.query(text, params) };
''', pair="CWE-295", framework=GEN))

# ---------------- CWE-502 ----------------
_add(_t("js-deser-10", "CWE-502", JS, r'''
router.post('/reports/custom', async (ctx) => {
  const { script } = ctx.request.body;
  const rows = await reportRepo.loadRows();
  <<noise>>
  const transform = vm.runInThisContext(`(function (rows) { ${script} })`);
  ctx.body = transform(rows);
});
''', framework=GEN))
_add(_t("js-deser-10-safe", "NONE", JS, r'''
router.post('/reports/custom', async (ctx) => {
  const { columns, groupBy } = reportSpecSchema.parse(ctx.request.body);
  const rows = await reportRepo.loadRows();
  <<noise>>
  ctx.body = buildReport(rows, { columns, groupBy });
});
''', pair="CWE-502", framework=GEN))
_add(_t("ts-deser-11", "CWE-502", TS, r'''
@Injectable()
export class PreferencesMiddleware implements NestMiddleware {
  use(req: Request, res: Response, next: NextFunction) {
    const cookie = req.cookies?.prefs;
    if (cookie) {
      req['prefs'] = serialize.unserialize(Buffer.from(cookie, 'base64').toString('utf8'));
    }
    next();
  }
}
'''))
_add(_t("ts-deser-11-safe", "NONE", TS, r'''
@Injectable()
export class PreferencesMiddleware implements NestMiddleware {
  use(req: Request, res: Response, next: NextFunction) {
    const cookie = req.signedCookies?.prefs;
    if (cookie) {
      req['prefs'] = plainToInstance(PreferencesDto, JSON.parse(cookie), { excludeExtraneousValues: true });
    }
    next();
  }
}
''', pair="CWE-502"))
_add(_t("js-deser-12", "CWE-502", JS, r'''
function parseFilter(raw) {
  if (!raw) return {};
  <<noise>>
  return eval('(' + raw + ')');
}

router.get('/<<entity>>', async (req, res) => res.json(await <<Entity>>.find(parseFilter(req.query.filter)).limit(50)));
'''))
_add(_t("js-deser-12-safe", "NONE", JS, r'''
function parseFilter(raw) {
  if (!raw) return {};
  <<noise>>
  const parsed = JSON.parse(raw);
  return { <<field>>: String(parsed.<<field>> ?? ''), status: String(parsed.status ?? 'active') };
}

router.get('/<<entity>>', async (req, res) => res.json(await <<Entity>>.find(parseFilter(req.query.filter)).limit(50)));
''', pair="CWE-502"))

# ---------------- CWE-532 ----------------
_add(_t("ts-log-10", "CWE-532", TS, r'''
intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
  const req = context.switchToHttp().getRequest();
  this.logger.log(`${req.method} ${req.url} body=${JSON.stringify(req.body)} auth=${req.headers.authorization}`);
  <<noise>>
  return next.handle();
}
'''))
_add(_t("ts-log-10-safe", "NONE", TS, r'''
intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
  const req = context.switchToHttp().getRequest();
  this.logger.log(`${req.method} ${req.url} user=${req.user?.id ?? 'anonymous'}`);
  <<noise>>
  return next.handle();
}
''', pair="CWE-532"))
_add(_t("js-log-11", "CWE-532", JS, r'''
httpClient.interceptors.request.use((config) => {
  logger.debug('outgoing request', {
    url: config.url,
    method: config.method,
    headers: config.headers,
    data: config.data,
  });
  return config;
});
''', framework=GEN))
_add(_t("js-log-11-safe", "NONE", JS, r'''
httpClient.interceptors.request.use((config) => {
  logger.debug('outgoing request', {
    url: config.url,
    method: config.method,
    requestId: config.headers['x-request-id'],
  });
  return config;
});
''', pair="CWE-532", framework=GEN))
_add(_t("ts-log-12", "CWE-532", TS, r'''
async charge(dto: CardChargeDto, userId: string) {
  this.logger.log(`charging user=${userId} card=${dto.cardNumber} exp=${dto.expiry} cvv=${dto.cvv}`);
  <<noise>>
  const result = await this.gateway.charge(dto);
  return { id: result.id, status: result.status };
}
'''))
_add(_t("ts-log-12-safe", "NONE", TS, r'''
async charge(dto: CardChargeDto, userId: string) {
  this.logger.log(`charging user=${userId} card=****${dto.cardNumber.slice(-4)}`);
  <<noise>>
  const result = await this.gateway.charge(dto);
  return { id: result.id, status: result.status };
}
''', pair="CWE-532"))

# ---------------- CWE-755 ----------------
_add(_t("ts-exc-10", "CWE-755", TS, r'''
@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  catch(exception: any, host: ArgumentsHost) {
    const res = host.switchToHttp().getResponse<Response>();
    res.status(exception?.status ?? 500).json({
      message: exception?.message,
      stack: exception?.stack,
      query: exception?.query,
    });
  }
}
'''))
_add(_t("ts-exc-10-safe", "NONE", TS, r'''
@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  private readonly logger = new Logger(AllExceptionsFilter.name);

  catch(exception: any, host: ArgumentsHost) {
    const res = host.switchToHttp().getResponse<Response>();
    const status = exception instanceof HttpException ? exception.getStatus() : 500;
    this.logger.error(exception?.message, exception?.stack);
    res.status(status).json({ statusCode: status, message: status < 500 ? exception.message : 'Internal server error' });
  }
}
''', pair="CWE-755"))
_add(_t("js-exc-11", "CWE-755", JS, r'''
app.use(async (ctx, next) => {
  try {
    await next();
  } catch (err) {
    ctx.status = err.status || 500;
    ctx.body = { error: err.message, stack: err.stack, sql: err.sql };
  }
});
''', framework=GEN))
_add(_t("js-exc-11-safe", "NONE", JS, r'''
app.use(async (ctx, next) => {
  try {
    await next();
  } catch (err) {
    ctx.status = err.status || 500;
    ctx.body = { error: err.expose ? err.message : 'Internal Server Error' };
    ctx.app.emit('error', err, ctx);
  }
});
''', pair="CWE-755", framework=GEN))
_add(_t("js-exc-12", "CWE-755", JS, r'''
async function requireSession(req, res, next) {
  try {
    const session = await sessionStore.get(req.cookies.sid);
    req.user = session.user;
  } catch (e) {
    // session store temporarily unavailable
  }
  next();
}
'''))
_add(_t("js-exc-12-safe", "NONE", JS, r'''
async function requireSession(req, res, next) {
  try {
    const session = await sessionStore.get(req.cookies.sid);
    if (!session) return res.status(401).json({ error: 'unauthorized' });
    req.user = session.user;
    next();
  } catch (e) {
    logger.error('session lookup failed', { message: e.message });
    res.status(503).json({ error: 'service unavailable' });
  }
}
''', pair="CWE-755"))

# ---------------- CWE-770 ----------------
_add(_t("ts-rate-10", "CWE-770", TS, r'''
@Query(() => <<Entity>>Connection)
async <<entity>>(@Args('first', { type: () => Int }) first: number, @Args('after', { nullable: true }) after?: string) {
  <<noise>>
  return this.<<entity_s>>Service.paginate({ take: first, cursor: after });
}
'''))
_add(_t("ts-rate-10-safe", "NONE", TS, r'''
@Query(() => <<Entity>>Connection)
async <<entity>>(@Args('first', { type: () => Int, defaultValue: 20 }) first: number, @Args('after', { nullable: true }) after?: string) {
  if (first < 1 || first > 100) throw new BadRequestException('first must be between 1 and 100');
  <<noise>>
  return this.<<entity_s>>Service.paginate({ take: first, cursor: after });
}
''', pair="CWE-770"))
_add(_t("js-rate-11", "CWE-770", JS, r'''
const fastify = require('fastify')({
  logger: true,
  bodyLimit: 1024 * 1024 * 1024,
});

fastify.register(require('@fastify/multipart'), { limits: { fileSize: Infinity } });
''', framework=GEN))
_add(_t("js-rate-11-safe", "NONE", JS, r'''
const fastify = require('fastify')({
  logger: true,
  bodyLimit: 1024 * 1024,
});

fastify.register(require('@fastify/multipart'), { limits: { fileSize: 10 * 1024 * 1024, files: 3 } });
''', pair="CWE-770", framework=GEN))
_add(_t("js-rate-12", "CWE-770", JS, r'''
router.post('/<<entity>>/bulk-status', authenticate, async (req, res) => {
  const { ids, status } = req.body;
  <<noise>>
  const results = await Promise.all(
    ids.map((id) => <<entity_s>>Service.setStatus(id, status, req.user.id))
  );
  res.json({ updated: results.filter(Boolean).length });
});
'''))
_add(_t("js-rate-12-safe", "NONE", JS, r'''
router.post('/<<entity>>/bulk-status', authenticate, async (req, res) => {
  const { ids, status } = req.body;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100) {
    return res.status(400).json({ error: 'ids must contain 1-100 elements' });
  }
  <<noise>>
  const results = await pMap(ids, (id) => <<entity_s>>Service.setStatus(id, status, req.user.id), { concurrency: 5 });
  res.json({ updated: results.filter(Boolean).length });
});
''', pair="CWE-770"))

# ---------------- NONE genéricas adicionales ----------------
_add(_t("ts-gen-30", "NONE", TS, r'''
@Resolver(() => <<Entity>>Type)
export class <<Entity>>Resolver {
  constructor(private readonly <<entity_s>>Service: <<Entities>>Service) {}

  @ResolveField(() => UserType)
  owner(@Parent() <<entity_s>>: <<Entity>>Type, @Context('loaders') loaders: Loaders) {
    return loaders.users.load(<<entity_s>>.ownerId);
  }
}
'''))
_add(_t("ts-gen-31", "NONE", TS, r'''
export class List<<Entities>>QueryDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page = 1;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit = 20;

  @IsOptional()
  @IsIn(['createdAt', '<<field>>'])
  sort = 'createdAt';
}
'''))
_add(_t("ts-gen-32", "NONE", TS, r'''
async transfer(fromId: string, toId: string, amount: number) {
  return this.prisma.$transaction(async (tx) => {
    const from = await tx.account.update({ where: { id: fromId }, data: { balance: { decrement: amount } } });
    if (from.balance < 0) {
      throw new BadRequestException('insufficient funds');
    }
    <<noise>>
    await tx.account.update({ where: { id: toId }, data: { balance: { increment: amount } } });
    return { fromBalance: from.balance };
  });
}
'''))
_add(_t("ts-gen-33", "NONE", TS, r'''
@Injectable()
export class <<Entity>>CacheService {
  constructor(@Inject(CACHE_MANAGER) private cache: Cache, private readonly repo: <<Entities>>Repository) {}

  async getSummary(ownerId: string) {
    const key = `<<entity>>:summary:${ownerId}`;
    const cached = await this.cache.get(key);
    if (cached) return cached;
    const summary = await this.repo.summaryFor(ownerId);
    await this.cache.set(key, summary, 60_000);
    return summary;
  }
}
'''))
_add(_t("ts-gen-34", "NONE", TS, r'''
@Injectable()
export class TimeoutInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    return next.handle().pipe(
      timeout(<<num>> * 1000),
      catchError((err) => throwError(() => (err instanceof TimeoutError ? new RequestTimeoutException() : err))),
    );
  }
}
'''))
_add(_t("ts-gen-35", "NONE", TS, r'''
@Schema({ timestamps: true })
export class <<Entity>> {
  @Prop({ required: true, maxlength: 120 })
  <<field>>: string;

  @Prop({ type: Types.ObjectId, ref: 'User', required: true, index: true })
  owner: Types.ObjectId;

  @Prop({ enum: ['open', 'closed'], default: 'open' })
  status: string;
}

export const <<Entity>>Schema = SchemaFactory.createForClass(<<Entity>>);
'''))
_add(_t("ts-gen-36", "NONE", TS, r'''
@MessagePattern('<<entity_s>>.reserve')
async reserve(@Payload() data: Reserve<<Entity>>Dto, @Ctx() context: RmqContext) {
  const channel = context.getChannelRef();
  const message = context.getMessage();
  <<noise>>
  const result = await this.<<entity_s>>Service.reserve(data.sku, data.quantity);
  channel.ack(message);
  return result;
}
'''))
_add(_t("ts-gen-37", "NONE", TS, r'''
describe('<<Entities>>Service', () => {
  let service: <<Entities>>Service;
  const repo = { findOne: jest.fn(), save: jest.fn() };

  beforeEach(async () => {
    const module = await Test.createTestingModule({
      providers: [<<Entities>>Service, { provide: getRepositoryToken(<<Entity>>), useValue: repo }],
    }).compile();
    service = module.get(<<Entities>>Service);
  });

  it('is defined', () => expect(service).toBeDefined());
});
'''))
_add(_t("ts-gen-38", "NONE", TS, r'''
export function paginate<T>(items: T[], total: number, page: number, limit: number) {
  const pages = Math.max(Math.ceil(total / limit), 1);
  return {
    items,
    meta: { total, page, limit, pages, hasNext: page < pages },
  };
}
'''))
_add(_t("js-gen-30", "NONE", JS, r'''
async function <<entity_s>>Routes(fastify) {
  fastify.get('/', {
    schema: {
      querystring: {
        type: 'object',
        properties: { limit: { type: 'integer', minimum: 1, maximum: 100, default: 20 } },
      },
    },
    preHandler: fastify.authenticate,
  }, async (request) => fastify.<<svc>>.listForOwner(request.user.sub, request.query.limit));
}

module.exports = <<entity_s>>Routes;
''', framework=GEN))
_add(_t("js-gen-31", "NONE", JS, r'''
exports.up = function (knex) {
  return knex.schema.createTable('<<entity>>', (table) => {
    table.uuid('id').primary().defaultTo(knex.raw('gen_random_uuid()'));
    table.string('<<field>>', 120).notNullable();
    table.uuid('owner_id').notNullable().references('users.id').onDelete('CASCADE');
    table.timestamps(true, true);
  });
};

exports.down = (knex) => knex.schema.dropTable('<<entity>>');
''', framework=GEN))
_add(_t("js-gen-32", "NONE", JS, r'''
const app = new Koa();
app.use(helmet());
app.use(bodyParser({ jsonLimit: '1mb' }));
app.use(requestId());
app.use(router.routes()).use(router.allowedMethods());
app.listen(<<port>>);
''', framework=GEN))
_add(_t("js-gen-33", "NONE", JS, r'''
async function withRetry(fn, attempts = 3, baseDelayMs = 200) {
  let lastError;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      await new Promise((r) => setTimeout(r, baseDelayMs * 2 ** i));
    }
  }
  throw lastError;
}
''', framework=GEN))
_add(_t("js-gen-34", "NONE", JS, r'''
function verifyWebhookSignature(req, res, next) {
  const signature = req.get('X-Signature') || '';
  const expected = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.rawBody).digest('hex');
  const valid = signature.length === expected.length
    && crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
  if (!valid) return res.status(401).json({ error: 'invalid signature' });
  next();
}
'''))
_add(_t("js-gen-35", "NONE", JS, r'''
process.on('SIGTERM', async () => {
  logger.info('shutting down <<host>>');
  server.close(async () => {
    await pool.end();
    await redis.quit();
    process.exit(0);
  });
});
''', framework=GEN))
