"""Plantillas Java / Spring Boot para el dataset de VulnMiner.

Cada plantilla es un método (con sus anotaciones), opcionalmente precedido de
una línea con las anotaciones de la clase, tal como lo segmenta el escáner.
"""
from __future__ import annotations


def _t(tid: str, cwe: str, code: str, pair: str | None = None) -> dict:
    d = {
        "id": tid,
        "cwe": cwe,
        "language": "java",
        "framework": "spring",
        "artifact_type": "source",
        "code": code,
    }
    if pair:
        d["pair"] = pair
    return d


TEMPLATES: list[dict] = [
    # ------------------------------------------------------------------
    # CWE-89 Inyección SQL
    # ------------------------------------------------------------------
    _t("java-sqli-01", "CWE-89", r'''
@GetMapping("/<<entity>>/search")
public List<Map<String, Object>> search(@RequestParam String <<inputVar>>) {
    <<noise>>
    String sql = "SELECT * FROM <<entity>> WHERE <<field>> = '" + <<inputVar>> + "'";
    return jdbcTemplate.queryForList(sql);
}
'''),
    _t("java-sqli-01-safe", "NONE", r'''
@GetMapping("/<<entity>>/search")
public List<Map<String, Object>> search(@RequestParam String <<inputVar>>) {
    <<noise>>
    String sql = "SELECT * FROM <<entity>> WHERE <<field>> = ?";
    return jdbcTemplate.queryForList(sql, <<inputVar>>);
}
''', pair="CWE-89"),
    _t("java-sqli-02", "CWE-89", r'''
public List<<<Entity>>> findBy<<Field>>(String <<inputVar>>, String sortColumn) {
    String jpql = "SELECT e FROM <<Entity>> e WHERE e.<<field>> LIKE '%" + <<inputVar>> + "%' ORDER BY e." + sortColumn;
    <<noise>>
    return entityManager.createQuery(jpql, <<Entity>>.class)
            .setMaxResults(<<num>>)
            .getResultList();
}
'''),
    _t("java-sqli-02-safe", "NONE", r'''
private static final Set<String> SORTABLE = Set.of("createdAt", "<<field>>", "id");

public List<<<Entity>>> findBy<<Field>>(String <<inputVar>>, String sortColumn) {
    String column = SORTABLE.contains(sortColumn) ? sortColumn : "id";
    String jpql = "SELECT e FROM <<Entity>> e WHERE e.<<field>> LIKE :pattern ORDER BY e." + column;
    <<noise>>
    return entityManager.createQuery(jpql, <<Entity>>.class)
            .setParameter("pattern", "%" + <<inputVar>> + "%")
            .setMaxResults(<<num>>)
            .getResultList();
}
''', pair="CWE-89"),
    _t("java-sqli-03", "CWE-89", r'''
@Repository
public int countByStatus(String status, String tenant) throws SQLException {
    try (Connection conn = dataSource.getConnection();
         Statement st = conn.createStatement()) {
        <<noise>>
        ResultSet rs = st.executeQuery("select count(*) from <<entity>> where status = '" + status
                + "' and tenant = '" + tenant + "'");
        rs.next();
        return rs.getInt(1);
    }
}
'''),
    _t("java-sqli-03-safe", "NONE", r'''
@Repository
public int countByStatus(String status, String tenant) throws SQLException {
    String sql = "select count(*) from <<entity>> where status = ? and tenant = ?";
    try (Connection conn = dataSource.getConnection();
         PreparedStatement ps = conn.prepareStatement(sql)) {
        ps.setString(1, status);
        ps.setString(2, tenant);
        <<noise>>
        try (ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        }
    }
}
''', pair="CWE-89"),
    _t("java-sqli-04", "CWE-89", r'''
public interface <<Entity>>RepositoryCustomImpl {
    default List<<<Entity>>> nativeSearch(EntityManager em, String <<inputVar>>) {
        Query q = em.createNativeQuery(
                String.format("SELECT * FROM <<entity>> WHERE <<field>> ILIKE '%%%s%%'", <<inputVar>>),
                <<Entity>>.class);
        return q.getResultList();
    }
}
'''),
    _t("java-sqli-04-safe", "NONE", r'''
public interface <<Entity>>Repository extends JpaRepository<<<Entity>>, Long> {

    @Query(value = "SELECT * FROM <<entity>> WHERE <<field>> ILIKE CONCAT('%', :term, '%')", nativeQuery = true)
    List<<<Entity>>> nativeSearch(@Param("term") String term);
}
''', pair="CWE-89"),

    # ------------------------------------------------------------------
    # CWE-78 Inyección de comandos
    # ------------------------------------------------------------------
    _t("java-cmdi-01", "CWE-78", r'''
@PostMapping("/tools/ping")
public ResponseEntity<String> ping(@RequestParam String host) throws IOException {
    <<noise>>
    Process p = Runtime.getRuntime().exec("ping -c <<num>> " + host);
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    return ResponseEntity.ok(out);
}
'''),
    _t("java-cmdi-01-safe", "NONE", r'''
private static final Pattern HOSTNAME = Pattern.compile("^[a-zA-Z0-9.-]{1,253}$");

@PostMapping("/tools/ping")
public ResponseEntity<String> ping(@RequestParam String host) throws IOException {
    if (!HOSTNAME.matcher(host).matches()) {
        return ResponseEntity.badRequest().body("invalid host");
    }
    <<noise>>
    Process p = new ProcessBuilder("ping", "-c", "<<num>>", host).start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    return ResponseEntity.ok(out);
}
''', pair="CWE-78"),
    _t("java-cmdi-02", "CWE-78", r'''
public Path convertReport(String <<inputVar>>, String format) throws Exception {
    Path target = workDir.resolve("report-" + UUID.randomUUID() + "." + format);
    ProcessBuilder pb = new ProcessBuilder("sh", "-c",
            "libreoffice --headless --convert-to " + format + " " + <<inputVar>> + " --outdir " + workDir);
    <<noise>>
    pb.redirectErrorStream(true);
    int code = pb.start().waitFor();
    log.info("conversion finished with code {}", code);
    return target;
}
'''),
    _t("java-cmdi-02-safe", "NONE", r'''
private static final Set<String> FORMATS = Set.of("pdf", "docx", "odt");

public Path convertReport(Path source, String format) throws Exception {
    if (!FORMATS.contains(format)) {
        throw new IllegalArgumentException("unsupported format");
    }
    ProcessBuilder pb = new ProcessBuilder("libreoffice", "--headless", "--convert-to", format,
            source.toString(), "--outdir", workDir.toString());
    <<noise>>
    pb.redirectErrorStream(true);
    int code = pb.start().waitFor();
    log.info("conversion finished with code {}", code);
    return workDir.resolve(source.getFileName().toString().replaceAll("\\.[^.]+$", "") + "." + format);
}
''', pair="CWE-78"),

    # ------------------------------------------------------------------
    # CWE-22 Path traversal
    # ------------------------------------------------------------------
    _t("java-path-01", "CWE-22", r'''
@GetMapping("/files/{name}")
public ResponseEntity<Resource> download(@PathVariable String name) throws IOException {
    <<noise>>
    Path file = Paths.get("/var/data/<<entity>>/" + name);
    Resource resource = new UrlResource(file.toUri());
    return ResponseEntity.ok()
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + "\"")
            .body(resource);
}
'''),
    _t("java-path-01-safe", "NONE", r'''
private final Path baseDir = Paths.get("/var/data/<<entity>>").toAbsolutePath().normalize();

@GetMapping("/files/{name}")
public ResponseEntity<Resource> download(@PathVariable String name) throws IOException {
    Path file = baseDir.resolve(name).normalize();
    if (!file.startsWith(baseDir)) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
    }
    <<noise>>
    Resource resource = new UrlResource(file.toUri());
    return ResponseEntity.ok().body(resource);
}
''', pair="CWE-22"),
    _t("java-path-02", "CWE-22", r'''
@PostMapping("/<<entity>>/{<<idVar>>}/attachments")
public void upload(@PathVariable Long <<idVar>>, @RequestParam("file") MultipartFile file) throws IOException {
    File dest = new File(uploadRoot, file.getOriginalFilename());
    <<noise>>
    file.transferTo(dest);
    attachmentService.register(<<idVar>>, dest.getAbsolutePath());
}
'''),
    _t("java-path-02-safe", "NONE", r'''
@PostMapping("/<<entity>>/{<<idVar>>}/attachments")
public void upload(@PathVariable Long <<idVar>>, @RequestParam("file") MultipartFile file) throws IOException {
    String ext = FilenameUtils.getExtension(file.getOriginalFilename());
    String storedName = UUID.randomUUID() + (ext.isBlank() ? "" : "." + ext.replaceAll("[^a-zA-Z0-9]", ""));
    File dest = new File(uploadRoot, storedName);
    <<noise>>
    file.transferTo(dest);
    attachmentService.register(<<idVar>>, dest.getAbsolutePath());
}
''', pair="CWE-22"),
    _t("java-path-03", "CWE-22", r'''
public String loadTemplate(String templateName) throws IOException {
    <<noise>>
    try (InputStream in = new FileInputStream(TEMPLATE_DIR + File.separator + templateName)) {
        return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
}
'''),
    _t("java-path-03-safe", "NONE", r'''
public String loadTemplate(String templateName) throws IOException {
    Path base = Paths.get(TEMPLATE_DIR).toRealPath();
    Path candidate = base.resolve(templateName).toRealPath();
    if (!candidate.startsWith(base)) {
        throw new SecurityException("template outside base directory");
    }
    <<noise>>
    return Files.readString(candidate, StandardCharsets.UTF_8);
}
''', pair="CWE-22"),

    # ------------------------------------------------------------------
    # CWE-639 BOLA / IDOR
    # ------------------------------------------------------------------
    _t("java-idor-01", "CWE-639", r'''
@PreAuthorize("isAuthenticated()")
@GetMapping("/<<entity>>/{<<idVar>>}")
public <<Entity>>Dto get(@PathVariable Long <<idVar>>) {
    <<noise>>
    return <<entity_s>>Repository.findById(<<idVar>>)
            .map(mapper::toDto)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
'''),
    _t("java-idor-01-safe", "NONE", r'''
@PreAuthorize("isAuthenticated()")
@GetMapping("/<<entity>>/{<<idVar>>}")
public <<Entity>>Dto get(@PathVariable Long <<idVar>>, @AuthenticationPrincipal UserPrincipal principal) {
    <<noise>>
    return <<entity_s>>Repository.findByIdAndOwnerId(<<idVar>>, principal.getId())
            .map(mapper::toDto)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
''', pair="CWE-639"),
    _t("java-idor-02", "CWE-639", r'''
@DeleteMapping("/<<entity>>/{<<idVar>>}")
@ResponseStatus(HttpStatus.NO_CONTENT)
public void delete(@PathVariable UUID <<idVar>>, Principal principal) {
    log.info("user {} deleting <<entity_s>> {}", principal.getName(), <<idVar>>);
    <<noise>>
    <<entity_s>>Service.deleteById(<<idVar>>);
}
'''),
    _t("java-idor-02-safe", "NONE", r'''
@DeleteMapping("/<<entity>>/{<<idVar>>}")
@ResponseStatus(HttpStatus.NO_CONTENT)
public void delete(@PathVariable UUID <<idVar>>, Principal principal) {
    <<Entity>> entity = <<entity_s>>Service.getRequired(<<idVar>>);
    if (!entity.getOwner().equals(principal.getName())) {
        throw new AccessDeniedException("not owner");
    }
    <<noise>>
    <<entity_s>>Service.delete(entity);
}
''', pair="CWE-639"),
    _t("java-idor-03", "CWE-639", r'''
@PutMapping("/accounts/{accountId}/<<entity>>/{<<idVar>>}")
public ResponseEntity<<<Entity>>Dto> update(@PathVariable Long accountId,
                                          @PathVariable Long <<idVar>>,
                                          @Valid @RequestBody Update<<Entity>>Request req) {
    <<Entity>> e = repository.findById(<<idVar>>).orElseThrow(NotFoundException::new);
    e.set<<Field>>(req.<<field>>());
    <<noise>>
    return ResponseEntity.ok(mapper.toDto(repository.save(e)));
}
'''),
    _t("java-idor-03-safe", "NONE", r'''
@PutMapping("/<<entity>>/{<<idVar>>}")
public ResponseEntity<<<Entity>>Dto> update(@PathVariable Long <<idVar>>,
                                          @Valid @RequestBody Update<<Entity>>Request req,
                                          Authentication auth) {
    Long accountId = ((AppUser) auth.getPrincipal()).getAccountId();
    <<Entity>> e = repository.findByIdAndAccountId(<<idVar>>, accountId).orElseThrow(NotFoundException::new);
    e.set<<Field>>(req.<<field>>());
    <<noise>>
    return ResponseEntity.ok(mapper.toDto(repository.save(e)));
}
''', pair="CWE-639"),

    # ------------------------------------------------------------------
    # CWE-285 Autorización a nivel de función
    # ------------------------------------------------------------------
    _t("java-authz-01", "CWE-285", r'''
@RestController
@DeleteMapping("/admin/<<entity>>/{<<idVar>>}")
public ResponseEntity<Void> purge(@PathVariable Long <<idVar>>) {
    <<noise>>
    adminService.hardDelete(<<idVar>>);
    return ResponseEntity.noContent().build();
}
'''),
    _t("java-authz-01-safe", "NONE", r'''
@RestController
@PreAuthorize("hasRole('ADMIN')")
@DeleteMapping("/admin/<<entity>>/{<<idVar>>}")
public ResponseEntity<Void> purge(@PathVariable Long <<idVar>>) {
    <<noise>>
    adminService.hardDelete(<<idVar>>);
    return ResponseEntity.noContent().build();
}
''', pair="CWE-285"),
    _t("java-authz-02", "CWE-285", r'''
@PostMapping("/internal/users/{userId}/roles")
public UserDto grantRole(@PathVariable Long userId, @RequestBody RoleRequest request) {
    User user = userRepository.findById(userId).orElseThrow();
    user.getRoles().add(request.role());
    <<noise>>
    log.info("role {} granted to {}", request.role(), userId);
    return userMapper.toDto(userRepository.save(user));
}
'''),
    _t("java-authz-02-safe", "NONE", r'''
@Secured("ROLE_SUPER_ADMIN")
@PostMapping("/internal/users/{userId}/roles")
public UserDto grantRole(@PathVariable Long userId, @RequestBody RoleRequest request) {
    User user = userRepository.findById(userId).orElseThrow();
    user.getRoles().add(request.role());
    <<noise>>
    log.info("role {} granted to {}", request.role(), userId);
    return userMapper.toDto(userRepository.save(user));
}
''', pair="CWE-285"),
    _t("java-authz-03", "CWE-285", r'''
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/public/**").permitAll()
            .anyRequest().permitAll())
        .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()));
    <<noise>>
    return http.build();
}
'''),
    _t("java-authz-03-safe", "NONE", r'''
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/public/**").permitAll()
            .requestMatchers("/api/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated())
        .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()));
    <<noise>>
    return http.build();
}
''', pair="CWE-285"),

    # ------------------------------------------------------------------
    # CWE-915 Mass assignment
    # ------------------------------------------------------------------
    _t("java-mass-01", "CWE-915", r'''
@PutMapping("/me")
public <<Entity>> updateProfile(@RequestBody <<Entity>> incoming, @AuthenticationPrincipal AppUser me) {
    incoming.setId(me.getId());
    <<noise>>
    return <<entity_s>>Repository.save(incoming);
}
'''),
    _t("java-mass-01-safe", "NONE", r'''
public record UpdateProfileRequest(@NotBlank String displayName, @Email String <<field>>) {}

@PutMapping("/me")
public <<Entity>>Dto updateProfile(@Valid @RequestBody UpdateProfileRequest body, @AuthenticationPrincipal AppUser me) {
    <<Entity>> current = <<entity_s>>Repository.findById(me.getId()).orElseThrow();
    current.setDisplayName(body.displayName());
    current.set<<Field>>(body.<<field>>());
    <<noise>>
    return mapper.toDto(<<entity_s>>Repository.save(current));
}
''', pair="CWE-915"),
    _t("java-mass-02", "CWE-915", r'''
@PatchMapping("/<<entity>>/{<<idVar>>}")
@Transactional
public <<Entity>>Dto patch(@PathVariable Long <<idVar>>, @RequestBody Map<String, Object> body, Principal principal) {
    <<Entity>> entity = repository.findByIdAndOwner(<<idVar>>, principal.getName()).orElseThrow();
    <<Entity>> changes = objectMapper.convertValue(body, <<Entity>>.class);
    BeanUtils.copyProperties(changes, entity, "id");
    <<noise>>
    return mapper.toDto(entity);
}
'''),
    _t("java-mass-02-safe", "NONE", r'''
@PatchMapping("/<<entity>>/{<<idVar>>}")
@Transactional
public <<Entity>>Dto patch(@PathVariable Long <<idVar>>, @Valid @RequestBody Patch<<Entity>>Request body, Principal principal) {
    <<Entity>> entity = repository.findByIdAndOwner(<<idVar>>, principal.getName()).orElseThrow();
    if (body.<<field>>() != null) {
        entity.set<<Field>>(body.<<field>>());
    }
    if (body.notes() != null) {
        entity.setNotes(body.notes());
    }
    <<noise>>
    return mapper.toDto(entity);
}
''', pair="CWE-915"),

    # ------------------------------------------------------------------
    # CWE-798 Secretos embebidos
    # ------------------------------------------------------------------
    _t("java-secret-01", "CWE-798", r'''
@Component
public class JwtTokenProvider {
    private static final String SECRET_KEY = "<<secret>>";

    public String createToken(String subject) {
        <<noise>>
        return Jwts.builder().setSubject(subject)
                .setExpiration(new Date(System.currentTimeMillis() + 3600_000))
                .signWith(Keys.hmacShaKeyFor(SECRET_KEY.getBytes()), SignatureAlgorithm.HS256)
                .compact();
    }
}
'''),
    _t("java-secret-01-safe", "NONE", r'''
@Component
public class JwtTokenProvider {
    @Value("${security.jwt.secret}")
    private String secretKey;

    public String createToken(String subject) {
        <<noise>>
        return Jwts.builder().setSubject(subject)
                .setExpiration(new Date(System.currentTimeMillis() + 3600_000))
                .signWith(Keys.hmacShaKeyFor(secretKey.getBytes()), SignatureAlgorithm.HS256)
                .compact();
    }
}
''', pair="CWE-798"),
    _t("java-secret-02", "CWE-798", r'''
@Bean
public DataSource dataSource() {
    HikariConfig cfg = new HikariConfig();
    cfg.setJdbcUrl("jdbc:postgresql://db:5432/<<db>>");
    cfg.setUsername("<<db>>_app");
    cfg.setPassword("<<password>>");
    <<noise>>
    cfg.setMaximumPoolSize(<<num>>);
    return new HikariDataSource(cfg);
}
'''),
    _t("java-secret-02-safe", "NONE", r'''
@Bean
public DataSource dataSource(Environment env) {
    HikariConfig cfg = new HikariConfig();
    cfg.setJdbcUrl(env.getRequiredProperty("DB_URL"));
    cfg.setUsername(env.getRequiredProperty("DB_USER"));
    cfg.setPassword(env.getRequiredProperty("DB_PASSWORD"));
    <<noise>>
    cfg.setMaximumPoolSize(<<num>>);
    return new HikariDataSource(cfg);
}
''', pair="CWE-798"),
    _t("java-secret-03", "CWE-798", r'''
public PaymentResponse charge(PaymentRequest req) {
    HttpHeaders headers = new HttpHeaders();
    headers.setBearerAuth("<<secret>>");
    headers.setContentType(MediaType.APPLICATION_JSON);
    <<noise>>
    return restTemplate.postForObject("https://<<ext_host>>/v1/charges",
            new HttpEntity<>(req, headers), PaymentResponse.class);
}
'''),
    _t("java-secret-03-safe", "NONE", r'''
public PaymentResponse charge(PaymentRequest req) {
    HttpHeaders headers = new HttpHeaders();
    headers.setBearerAuth(secretsClient.getSecret("payments/api-key"));
    headers.setContentType(MediaType.APPLICATION_JSON);
    <<noise>>
    return restTemplate.postForObject("https://<<ext_host>>/v1/charges",
            new HttpEntity<>(req, headers), PaymentResponse.class);
}
''', pair="CWE-798"),

    # ------------------------------------------------------------------
    # CWE-287 Autenticación incorrecta
    # ------------------------------------------------------------------
    _t("java-auth-01", "CWE-287", r'''
public Authentication parseToken(String token) {
    <<noise>>
    String unsigned = token.substring(0, token.lastIndexOf('.') + 1);
    Claims claims = Jwts.parser().parseClaimsJwt(unsigned).getBody();
    List<SimpleGrantedAuthority> roles = ((List<String>) claims.get("roles")).stream()
            .map(SimpleGrantedAuthority::new).toList();
    return new UsernamePasswordAuthenticationToken(claims.getSubject(), null, roles);
}
'''),
    _t("java-auth-01-safe", "NONE", r'''
public Authentication parseToken(String token) {
    <<noise>>
    Claims claims = Jwts.parserBuilder()
            .setSigningKey(signingKey)
            .requireIssuer("<<host>>")
            .build()
            .parseClaimsJws(token)
            .getBody();
    List<SimpleGrantedAuthority> roles = ((List<String>) claims.get("roles")).stream()
            .map(SimpleGrantedAuthority::new).toList();
    return new UsernamePasswordAuthenticationToken(claims.getSubject(), null, roles);
}
''', pair="CWE-287"),
    _t("java-auth-02", "CWE-287", r'''
@PostMapping("/auth/login")
public ResponseEntity<TokenResponse> login(@RequestBody LoginRequest req) {
    UserAccount account = accountRepository.findByUsername(req.username())
            .orElseThrow(() -> new BadCredentialsException("invalid"));
    <<noise>>
    if (!account.getPassword().equals(req.password())) {
        throw new BadCredentialsException("invalid");
    }
    return ResponseEntity.ok(new TokenResponse(tokenService.issue(account)));
}
'''),
    _t("java-auth-02-safe", "NONE", r'''
@PostMapping("/auth/login")
public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest req) {
    UserAccount account = accountRepository.findByUsername(req.username())
            .orElseThrow(() -> new BadCredentialsException("invalid"));
    <<noise>>
    if (!passwordEncoder.matches(req.password(), account.getPasswordHash())) {
        throw new BadCredentialsException("invalid");
    }
    return ResponseEntity.ok(new TokenResponse(tokenService.issue(account)));
}
''', pair="CWE-287"),
    _t("java-auth-03", "CWE-287", r'''
@Configuration
@Bean
public PasswordEncoder passwordEncoder() {
    <<noise>>
    return NoOpPasswordEncoder.getInstance();
}
'''),
    _t("java-auth-03-safe", "NONE", r'''
@Configuration
@Bean
public PasswordEncoder passwordEncoder() {
    <<noise>>
    return new BCryptPasswordEncoder(12);
}
''', pair="CWE-287"),

    # ------------------------------------------------------------------
    # CWE-16 Configuración incorrecta
    # ------------------------------------------------------------------
    _t("java-misconf-01", "CWE-16", r'''
@RestController
@CrossOrigin(origins = "*", allowedHeaders = "*")
@GetMapping("/<<entity>>/summary")
public SummaryDto summary() {
    <<noise>>
    return <<entity_s>>Service.summary();
}
'''),
    _t("java-misconf-01-safe", "NONE", r'''
@RestController
@CrossOrigin(origins = "https://app.<<ext_host>>")
@GetMapping("/<<entity>>/summary")
public SummaryDto summary() {
    <<noise>>
    return <<entity_s>>Service.summary();
}
''', pair="CWE-16"),
    _t("java-misconf-02", "CWE-16", r'''
@Bean
public SecurityFilterChain api(HttpSecurity http) throws Exception {
    http.csrf(csrf -> csrf.disable())
        .cors(cors -> cors.configurationSource(request -> {
            CorsConfiguration c = new CorsConfiguration();
            c.setAllowedOriginPatterns(List.of("*"));
            c.setAllowedMethods(List.of("*"));
            c.setAllowCredentials(true);
            return c;
        }))
        .authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .formLogin(Customizer.withDefaults());
    return http.build();
}
'''),
    _t("java-misconf-02-safe", "NONE", r'''
@Bean
public SecurityFilterChain api(HttpSecurity http) throws Exception {
    http.csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()))
        .cors(cors -> cors.configurationSource(request -> {
            CorsConfiguration c = new CorsConfiguration();
            c.setAllowedOrigins(List.of("https://portal.<<ext_host>>"));
            c.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
            c.setAllowCredentials(true);
            return c;
        }))
        .authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .formLogin(Customizer.withDefaults());
    return http.build();
}
''', pair="CWE-16"),
    _t("java-misconf-03", "CWE-16", r'''
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/h2-console/**", "/actuator/**").permitAll()
            .anyRequest().authenticated())
        .headers(h -> h.frameOptions(f -> f.disable()))
        .httpBasic(Customizer.withDefaults());
    <<noise>>
    return http.build();
}
'''),
    _t("java-misconf-03-safe", "NONE", r'''
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/actuator/health", "/actuator/info").permitAll()
            .requestMatchers("/actuator/**").hasRole("OPS")
            .anyRequest().authenticated())
        .httpBasic(Customizer.withDefaults());
    <<noise>>
    return http.build();
}
''', pair="CWE-16"),

    # ------------------------------------------------------------------
    # CWE-918 SSRF
    # ------------------------------------------------------------------
    _t("java-ssrf-01", "CWE-918", r'''
@GetMapping("/preview")
public ResponseEntity<String> preview(@RequestParam String url) {
    <<noise>>
    String body = restTemplate.getForObject(url, String.class);
    return ResponseEntity.ok(body);
}
'''),
    _t("java-ssrf-01-safe", "NONE", r'''
private static final Set<String> ALLOWED_HOSTS = Set.of("<<ext_host>>", "cdn.<<ext_host>>");

@GetMapping("/preview")
public ResponseEntity<String> preview(@RequestParam String url) {
    URI uri = URI.create(url);
    if (!"https".equals(uri.getScheme()) || !ALLOWED_HOSTS.contains(uri.getHost())) {
        return ResponseEntity.badRequest().body("host not allowed");
    }
    <<noise>>
    return ResponseEntity.ok(restTemplate.getForObject(uri, String.class));
}
''', pair="CWE-918"),
    _t("java-ssrf-02", "CWE-918", r'''
@PostMapping("/webhooks/test")
public Mono<String> testWebhook(@RequestBody WebhookConfig config) {
    <<noise>>
    return webClient.post()
            .uri(config.callbackUrl())
            .bodyValue(Map.of("event", "ping"))
            .retrieve()
            .bodyToMono(String.class);
}
'''),
    _t("java-ssrf-02-safe", "NONE", r'''
@PostMapping("/webhooks/test")
public Mono<String> testWebhook(@RequestBody WebhookConfig config) {
    URI target = webhookUrlValidator.requirePublicHttps(config.callbackUrl());
    <<noise>>
    return webClient.post()
            .uri(target)
            .bodyValue(Map.of("event", "ping"))
            .retrieve()
            .bodyToMono(String.class);
}
''', pair="CWE-918"),
    _t("java-ssrf-03", "CWE-918", r'''
public byte[] fetchAvatar(String imageUrl) throws IOException {
    URL url = new URL(imageUrl);
    HttpURLConnection conn = (HttpURLConnection) url.openConnection();
    conn.setConnectTimeout(3000);
    <<noise>>
    try (InputStream in = conn.getInputStream()) {
        return in.readNBytes(2 * 1024 * 1024);
    }
}
'''),
    _t("java-ssrf-03-safe", "NONE", r'''
public byte[] fetchAvatar(String avatarKey) throws IOException {
    if (!avatarKey.matches("[a-f0-9]{32}")) {
        throw new IllegalArgumentException("invalid key");
    }
    URL url = new URL("https://avatars.<<ext_host>>/img/" + avatarKey + ".png");
    HttpURLConnection conn = (HttpURLConnection) url.openConnection();
    conn.setConnectTimeout(3000);
    <<noise>>
    try (InputStream in = conn.getInputStream()) {
        return in.readNBytes(2 * 1024 * 1024);
    }
}
''', pair="CWE-918"),

    # ------------------------------------------------------------------
    # CWE-327 Criptografía débil
    # ------------------------------------------------------------------
    _t("java-crypto-01", "CWE-327", r'''
public String hashPassword(String raw) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("MD5");
    <<noise>>
    byte[] digest = md.digest(raw.getBytes(StandardCharsets.UTF_8));
    return HexFormat.of().formatHex(digest);
}
'''),
    _t("java-crypto-01-safe", "NONE", r'''
public String hashPassword(String raw) {
    <<noise>>
    return passwordEncoder.encode(raw);
}

public boolean verify(String raw, String stored) {
    return passwordEncoder.matches(raw, stored);
}
''', pair="CWE-327"),
    _t("java-crypto-02", "CWE-327", r'''
public byte[] encrypt<<Field>>(String plain, SecretKey key) throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
    cipher.init(Cipher.ENCRYPT_MODE, key);
    <<noise>>
    return cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
}
'''),
    _t("java-crypto-02-safe", "NONE", r'''
public byte[] encrypt<<Field>>(String plain, SecretKey key) throws GeneralSecurityException {
    byte[] iv = new byte[12];
    secureRandom.nextBytes(iv);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
    <<noise>>
    byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
    return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
}
''', pair="CWE-327"),
    _t("java-crypto-03", "CWE-327", r'''
public String generateResetToken(Long userId) {
    Random random = new Random();
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 32; i++) {
        sb.append(Integer.toHexString(random.nextInt(16)));
    }
    <<noise>>
    resetTokenRepository.save(new ResetToken(userId, sb.toString(), Instant.now().plusSeconds(900)));
    return sb.toString();
}
'''),
    _t("java-crypto-03-safe", "NONE", r'''
private final SecureRandom secureRandom = new SecureRandom();

public String generateResetToken(Long userId) {
    byte[] bytes = new byte[32];
    secureRandom.nextBytes(bytes);
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    <<noise>>
    resetTokenRepository.save(new ResetToken(userId, token, Instant.now().plusSeconds(900)));
    return token;
}
''', pair="CWE-327"),
    _t("java-crypto-04", "CWE-327", r'''
public String sign(String payload) throws NoSuchAlgorithmException {
    MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
    sha1.update(payload.getBytes(StandardCharsets.UTF_8));
    <<noise>>
    return Base64.getEncoder().encodeToString(sha1.digest());
}
'''),
    _t("java-crypto-04-safe", "NONE", r'''
public String sign(String payload) throws GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
    <<noise>>
    return Base64.getEncoder().encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
}
''', pair="CWE-327"),

    # ------------------------------------------------------------------
    # CWE-295 TLS
    # ------------------------------------------------------------------
    _t("java-tls-01", "CWE-295", r'''
@Bean
public RestTemplate partnerRestTemplate() throws Exception {
    TrustManager[] trustAll = new TrustManager[] { new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }};
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, trustAll, new SecureRandom());
    HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
    return new RestTemplate();
}
'''),
    _t("java-tls-01-safe", "NONE", r'''
@Bean
public RestTemplate partnerRestTemplate(SslBundles sslBundles, RestTemplateBuilder builder) {
    <<noise>>
    return builder
            .setSslBundle(sslBundles.getBundle("partner"))
            .setConnectTimeout(Duration.ofSeconds(5))
            .setReadTimeout(Duration.ofSeconds(<<num>>))
            .build();
}
''', pair="CWE-295"),
    _t("java-tls-02", "CWE-295", r'''
public String callLegacy(String path) throws IOException {
    HttpsURLConnection conn = (HttpsURLConnection) new URL("https://<<ext_host>>" + path).openConnection();
    conn.setHostnameVerifier((hostname, session) -> true);
    <<noise>>
    try (InputStream in = conn.getInputStream()) {
        return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
}
'''),
    _t("java-tls-02-safe", "NONE", r'''
public String callLegacy(String path) throws IOException {
    HttpsURLConnection conn = (HttpsURLConnection) new URL("https://<<ext_host>>" + path).openConnection();
    conn.setSSLSocketFactory(pinnedContext.getSocketFactory());
    <<noise>>
    try (InputStream in = conn.getInputStream()) {
        return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
}
''', pair="CWE-295"),

    # ------------------------------------------------------------------
    # CWE-502 Deserialización
    # ------------------------------------------------------------------
    _t("java-deser-01", "CWE-502", r'''
@PostMapping(value = "/<<entity>>/import", consumes = "application/octet-stream")
public ResponseEntity<Integer> importBatch(HttpServletRequest request) throws Exception {
    try (ObjectInputStream ois = new ObjectInputStream(request.getInputStream())) {
        List<<<Entity>>> batch = (List<<<Entity>>>) ois.readObject();
        <<noise>>
        return ResponseEntity.ok(service.saveAll(batch).size());
    }
}
'''),
    _t("java-deser-01-safe", "NONE", r'''
@PostMapping(value = "/<<entity>>/import", consumes = MediaType.APPLICATION_JSON_VALUE)
public ResponseEntity<Integer> importBatch(@Valid @RequestBody List<@Valid <<Entity>>ImportDto> batch) {
    <<noise>>
    List<<<Entity>>> entities = batch.stream().map(mapper::toEntity).toList();
    return ResponseEntity.ok(service.saveAll(entities).size());
}
''', pair="CWE-502"),
    _t("java-deser-02", "CWE-502", r'''
public Settings loadSettings(MultipartFile file) throws IOException {
    <<noise>>
    try (XMLDecoder decoder = new XMLDecoder(file.getInputStream())) {
        return (Settings) decoder.readObject();
    }
}
'''),
    _t("java-deser-02-safe", "NONE", r'''
public Settings loadSettings(MultipartFile file) throws IOException {
    XmlMapper xml = XmlMapper.builder()
            .disable(MapperFeature.DEFAULT_VIEW_INCLUSION)
            .build();
    <<noise>>
    return xml.readValue(file.getInputStream(), Settings.class);
}
''', pair="CWE-502"),

    # ------------------------------------------------------------------
    # CWE-532 Datos sensibles en logs
    # ------------------------------------------------------------------
    _t("java-log-01", "CWE-532", r'''
@PostMapping("/auth/register")
public ResponseEntity<UserDto> register(@Valid @RequestBody RegisterRequest req) {
    log.info("registering user {} with password {}", req.email(), req.password());
    <<noise>>
    UserDto created = userService.register(req);
    return ResponseEntity.status(HttpStatus.CREATED).body(created);
}
'''),
    _t("java-log-01-safe", "NONE", r'''
@PostMapping("/auth/register")
public ResponseEntity<UserDto> register(@Valid @RequestBody RegisterRequest req) {
    <<noise>>
    UserDto created = userService.register(req);
    log.info("registered user id={}", created.id());
    return ResponseEntity.status(HttpStatus.CREATED).body(created);
}
''', pair="CWE-532"),
    _t("java-log-02", "CWE-532", r'''
public void forwardPayment(PaymentRequest req, String authorization) {
    LOGGER.debug("forwarding payment card={} cvv={} auth={}", req.cardNumber(), req.cvv(), authorization);
    <<noise>>
    paymentClient.forward(req, authorization);
}
'''),
    _t("java-log-02-safe", "NONE", r'''
public void forwardPayment(PaymentRequest req, String authorization) {
    LOGGER.debug("forwarding payment for order={} last4={}", req.orderId(),
            req.cardNumber().substring(req.cardNumber().length() - 4));
    <<noise>>
    paymentClient.forward(req, authorization);
}
''', pair="CWE-532"),

    # ------------------------------------------------------------------
    # CWE-755 Manejo inadecuado de excepciones
    # ------------------------------------------------------------------
    _t("java-exc-01", "CWE-755", r'''
public void validateSignature(String payload, String signature) {
    try {
        <<noise>>
        signatureVerifier.verify(payload, signature);
    } catch (Exception e) {
    }
}
'''),
    _t("java-exc-01-safe", "NONE", r'''
public void validateSignature(String payload, String signature) {
    try {
        <<noise>>
        signatureVerifier.verify(payload, signature);
    } catch (SignatureException e) {
        log.warn("invalid webhook signature: {}", e.getMessage());
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "invalid signature");
    }
}
''', pair="CWE-755"),
    _t("java-exc-02", "CWE-755", r'''
@ControllerAdvice
@ExceptionHandler(Exception.class)
public ResponseEntity<Map<String, Object>> handle(Exception e) {
    <<noise>>
    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
            .body(Map.of("error", e.toString(), "trace", Arrays.toString(e.getStackTrace())));
}
'''),
    _t("java-exc-02-safe", "NONE", r'''
@ControllerAdvice
@ExceptionHandler(Exception.class)
public ResponseEntity<Map<String, Object>> handle(Exception e) {
    String ref = UUID.randomUUID().toString();
    log.error("unhandled error ref={}", ref, e);
    <<noise>>
    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
            .body(Map.of("error", "internal error", "reference", ref));
}
''', pair="CWE-755"),
    _t("java-exc-03", "CWE-755", r'''
public boolean hasPermission(Long userId, String permission) {
    try {
        <<noise>>
        return permissionClient.check(userId, permission);
    } catch (Exception ex) {
        log.warn("permission service unavailable, continuing");
        return true;
    }
}
'''),
    _t("java-exc-03-safe", "NONE", r'''
public boolean hasPermission(Long userId, String permission) {
    try {
        <<noise>>
        return permissionClient.check(userId, permission);
    } catch (RestClientException ex) {
        log.warn("permission service unavailable for user {}", userId);
        return false;
    }
}
''', pair="CWE-755"),

    # ------------------------------------------------------------------
    # CWE-770 Consumo de recursos sin límites
    # ------------------------------------------------------------------
    _t("java-dos-01", "CWE-770", r'''
@GetMapping("/<<entity>>")
public Page<<<Entity>>Dto> list(@RequestParam(defaultValue = "0") int page,
                              @RequestParam(defaultValue = "20") int size) {
    <<noise>>
    return repository.findAll(PageRequest.of(page, size, Sort.by("createdAt").descending()))
            .map(mapper::toDto);
}
'''),
    _t("java-dos-01-safe", "NONE", r'''
private static final int MAX_PAGE_SIZE = <<num>>;

@GetMapping("/<<entity>>")
public Page<<<Entity>>Dto> list(@RequestParam(defaultValue = "0") @Min(0) int page,
                              @RequestParam(defaultValue = "20") int size) {
    int safeSize = Math.min(Math.max(size, 1), MAX_PAGE_SIZE);
    <<noise>>
    return repository.findAll(PageRequest.of(page, safeSize, Sort.by("createdAt").descending()))
            .map(mapper::toDto);
}
''', pair="CWE-770"),
    _t("java-dos-02", "CWE-770", r'''
@PostMapping("/<<entity>>/bulk")
public ImportResult bulkImport(@RequestParam("file") MultipartFile file) throws IOException {
    byte[] content = file.getBytes();
    List<String> lines = new String(content, StandardCharsets.UTF_8).lines().toList();
    <<noise>>
    return importService.process(lines);
}
'''),
    _t("java-dos-02-safe", "NONE", r'''
private static final long MAX_UPLOAD = 5L * 1024 * 1024;

@PostMapping("/<<entity>>/bulk")
public ImportResult bulkImport(@RequestParam("file") MultipartFile file) throws IOException {
    if (file.getSize() > MAX_UPLOAD) {
        throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
    }
    <<noise>>
    try (BufferedReader reader = new BufferedReader(new InputStreamReader(file.getInputStream()))) {
        return importService.process(reader.lines().limit(10_000).toList());
    }
}
''', pair="CWE-770"),

    # ------------------------------------------------------------------
    # NONE genéricas
    # ------------------------------------------------------------------
    _t("java-none-01", "NONE", r'''
public record <<Entity>>Dto(Long id, String <<field>>, Instant createdAt) {
    public static <<Entity>>Dto from(<<Entity>> e) {
        return new <<Entity>>Dto(e.getId(), e.get<<Field>>(), e.getCreatedAt());
    }
}
'''),
    _t("java-none-02", "NONE", r'''
@Mapper(componentModel = "spring")
public interface <<Entity>>Mapper {
    <<Entity>>Dto toDto(<<Entity>> entity);

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "createdAt", ignore = true)
    <<Entity>> toEntity(Create<<Entity>>Request request);
}
'''),
    _t("java-none-03", "NONE", r'''
@RestController
@GetMapping("/health")
public Map<String, Object> health() {
    <<noise>>
    return Map.of("status", "UP", "service", "<<svc>>", "time", Instant.now().toString());
}
'''),
    _t("java-none-04", "NONE", r'''
public interface <<Entity>>Repository extends JpaRepository<<<Entity>>, Long> {
    Optional<<<Entity>>> findBy<<Field>>(String <<field>>);

    Page<<<Entity>>> findByOwnerId(Long ownerId, Pageable pageable);

    boolean existsBy<<Field>>IgnoreCase(String <<field>>);
}
'''),
    _t("java-none-05", "NONE", r'''
@PostMapping("/<<entity>>")
@ResponseStatus(HttpStatus.CREATED)
public <<Entity>>Dto create(@Valid @RequestBody Create<<Entity>>Request request,
                           @AuthenticationPrincipal AppUser user) {
    <<noise>>
    return <<entity_s>>Service.create(request, user.getId());
}
'''),
    _t("java-none-06", "NONE", r'''
@Service
@Transactional(readOnly = true)
public <<Entity>>Dto getForOwner(Long <<idVar>>, Long ownerId) {
    <<noise>>
    return repository.findByIdAndOwnerId(<<idVar>>, ownerId)
            .map(<<Entity>>Dto::from)
            .orElseThrow(() -> new EntityNotFoundException("<<entity_s>> not found"));
}
'''),
    _t("java-none-07", "NONE", r'''
@ControllerAdvice
@ExceptionHandler(MethodArgumentNotValidException.class)
public ResponseEntity<Map<String, String>> handleValidation(MethodArgumentNotValidException ex) {
    Map<String, String> errors = new HashMap<>();
    ex.getBindingResult().getFieldErrors()
            .forEach(fe -> errors.put(fe.getField(), fe.getDefaultMessage()));
    <<noise>>
    return ResponseEntity.badRequest().body(errors);
}
'''),
    _t("java-none-08", "NONE", r'''
@RestControllerAdvice
@ExceptionHandler(EntityNotFoundException.class)
public ProblemDetail handleNotFound(EntityNotFoundException ex, HttpServletRequest request) {
    log.info("resource not found path={}", request.getRequestURI());
    ProblemDetail pd = ProblemDetail.forStatus(HttpStatus.NOT_FOUND);
    pd.setTitle("Resource not found");
    return pd;
}
'''),
    _t("java-none-09", "NONE", r'''
@Configuration
@Bean
public WebClient <<svc>>Client(WebClient.Builder builder,
                              @Value("${clients.<<svc>>.base-url}") String baseUrl) {
    <<noise>>
    return builder.baseUrl(baseUrl)
            .defaultHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
            .build();
}
'''),
    _t("java-none-10", "NONE", r'''
public record Create<<Entity>>Request(
        @NotBlank @Size(max = 120) String <<field>>,
        @NotNull @Positive BigDecimal amount,
        @Size(max = 500) String notes) {
}
'''),
    _t("java-none-11", "NONE", r'''
@Service
public BigDecimal calculateTotal(List<LineItem> items, BigDecimal taxRate) {
    <<noise>>
    BigDecimal subtotal = items.stream()
            .map(i -> i.unitPrice().multiply(BigDecimal.valueOf(i.quantity())))
            .reduce(BigDecimal.ZERO, BigDecimal::add);
    return subtotal.add(subtotal.multiply(taxRate)).setScale(2, RoundingMode.HALF_UP);
}
'''),
    _t("java-none-12", "NONE", r'''
@Test
void shouldRejectNegativeQuantity() {
    var request = new CreateOrderRequest("SKU-<<num>>", -1);
    <<noise>>
    assertThatThrownBy(() -> orderService.create(request))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("quantity");
}
'''),
    _t("java-none-13", "NONE", r'''
@KafkaListener(topics = "<<entity>>-events", groupId = "<<svc>>")
public void onEvent(<<Entity>>Event event) {
    log.info("received event type={} id={}", event.type(), event.<<idVar>>());
    <<noise>>
    projectionService.apply(event);
}
'''),
    _t("java-none-14", "NONE", r'''
@Scheduled(cron = "0 0 3 * * *")
public void purgeExpiredSessions() {
    Instant cutoff = Instant.now().minus(Duration.ofDays(<<num>>));
    <<noise>>
    int removed = sessionRepository.deleteByLastSeenBefore(cutoff);
    log.info("purged {} expired sessions", removed);
}
'''),
    _t("java-none-15", "NONE", r'''
public Optional<<<Entity>>Dto> fetchFromUpstream(Long <<idVar>>) {
    try {
        <<noise>>
        return Optional.ofNullable(restClient.get()
                .uri("/<<entity>>/{id}", <<idVar>>)
                .retrieve()
                .body(<<Entity>>Dto.class));
    } catch (HttpClientErrorException.NotFound e) {
        return Optional.empty();
    }
}
'''),
    _t("java-none-16", "NONE", r'''
@Configuration
@Bean
public PasswordEncoder passwordEncoder() {
    return PasswordEncoderFactories.createDelegatingPasswordEncoder();
}
'''),
    _t("java-none-17", "NONE", r'''
@PreAuthorize("hasRole('ADMIN')")
@GetMapping("/admin/stats")
public StatsDto stats() {
    <<noise>>
    return new StatsDto(userRepository.count(), orderRepository.countByStatus("PAID"));
}
'''),
    _t("java-none-18", "NONE", r'''
public void processOrder(Long orderId) {
    try {
        <<noise>>
        fulfillmentService.fulfill(orderId);
    } catch (InventoryException e) {
        log.error("fulfillment failed for order {}", orderId, e);
        throw new OrderProcessingException("fulfillment failed", e);
    }
}
'''),
    _t("java-none-19", "NONE", r'''
public String normalize<<Field>>(String value) {
    if (value == null) {
        return null;
    }
    <<noise>>
    return Normalizer.normalize(value.trim(), Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
}
'''),
    _t("java-none-20", "NONE", r'''
@Bean
public OpenAPI apiInfo() {
    return new OpenAPI().info(new Info()
            .title("<<Entities>> API")
            .version("v<<num>>")
            .description("Operaciones sobre <<entity>>"));
}
'''),
    _t("java-none-21", "NONE", r'''
@Entity
@Table(name = "<<entity>>")
public class <<Entity>> {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 120)
    private String <<field>>;

    @Column(name = "owner_id", nullable = false)
    private Long ownerId;
}
'''),
    _t("java-none-22", "NONE", r'''
@Component
public class <<Entity>>Validator {
    public void validate(Create<<Entity>>Request req) {
        if (req.amount().compareTo(BigDecimal.ZERO) <= 0) {
            throw new ValidationException("amount must be positive");
        }
        <<noise>>
        if (req.<<field>>().length() > 120) {
            throw new ValidationException("<<field>> too long");
        }
    }
}
'''),
    _t("java-none-23", "NONE", r'''
@Retryable(retryFor = RestClientException.class, maxAttempts = 3, backoff = @Backoff(delay = 500))
public InventoryStatus reserve(String sku, int quantity) {
    <<noise>>
    return restTemplate.postForObject("http://<<host>>:<<port>>/reservations",
            new ReservationRequest(sku, quantity), InventoryStatus.class);
}
'''),
    _t("java-none-24", "NONE", r'''
@GetMapping("/me/<<entity>>")
public Page<<<Entity>>Dto> mine(@AuthenticationPrincipal AppUser user,
                              @PageableDefault(size = 20) @MaxPageSize(<<num>>) Pageable pageable) {
    <<noise>>
    return repository.findByOwnerId(user.getId(), pageable).map(<<Entity>>Dto::from);
}
'''),
    _t("java-none-25", "NONE", r'''
public String checksum(Path file) throws IOException, NoSuchAlgorithmException {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    try (InputStream in = Files.newInputStream(file)) {
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            digest.update(buffer, 0, read);
        }
    }
    return HexFormat.of().formatHex(digest.digest());
}
'''),
    _t("java-none-26", "NONE", r'''
@Bean
public JwtDecoder jwtDecoder(@Value("${spring.security.oauth2.resourceserver.jwt.jwk-set-uri}") String jwkSetUri) {
    NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
    OAuth2TokenValidator<Jwt> validator = JwtValidators.createDefaultWithIssuer("https://auth.<<ext_host>>");
    decoder.setJwtValidator(validator);
    return decoder;
}
'''),
    _t("java-none-27", "NONE", r'''
@Override
public void addInterceptors(InterceptorRegistry registry) {
    <<noise>>
    registry.addInterceptor(new RequestIdInterceptor()).addPathPatterns("/api/**");
    registry.addInterceptor(metricsInterceptor).addPathPatterns("/api/**");
}
'''),
    _t("java-none-28", "NONE", r'''
@Transactional
public void transfer(Long fromId, Long toId, BigDecimal amount) {
    Account from = accountRepository.findByIdForUpdate(fromId).orElseThrow();
    Account to = accountRepository.findByIdForUpdate(toId).orElseThrow();
    if (from.getBalance().compareTo(amount) < 0) {
        throw new InsufficientFundsException(fromId);
    }
    <<noise>>
    from.debit(amount);
    to.credit(amount);
}
'''),
    _t("java-none-29", "NONE", r'''
@Bean
public Executor taskExecutor() {
    ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
    executor.setCorePoolSize(4);
    executor.setMaxPoolSize(<<num>>);
    executor.setQueueCapacity(500);
    executor.setThreadNamePrefix("<<svc>>-");
    executor.initialize();
    return executor;
}
'''),
    _t("java-none-30", "NONE", r'''
@EventListener(ApplicationReadyEvent.class)
public void onReady() {
    log.info("service {} started on port {}", "<<svc>>", "<<port>>");
    <<noise>>
    cacheWarmer.warm();
}
'''),
    _t("java-none-31", "NONE", r'''
@Override
protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
    String requestId = Optional.ofNullable(request.getHeader("X-Request-Id")).orElse(UUID.randomUUID().toString());
    MDC.put("requestId", requestId);
    try {
        response.setHeader("X-Request-Id", requestId);
        chain.doFilter(request, response);
    } finally {
        MDC.remove("requestId");
    }
}
'''),
    _t("java-none-32", "NONE", r'''
@GetMapping("/<<entity>>/search")
public List<<<Entity>>Dto> search(@RequestParam @Size(min = 2, max = 50) String <<inputVar>>) {
    <<noise>>
    return repository.findTop20By<<Field>>ContainingIgnoreCase(<<inputVar>>)
            .stream().map(<<Entity>>Dto::from).toList();
}
'''),
]


# ======================================================================
# Ampliación de diversidad: capa de servicio, @Query nativa, WebFlux,
# filtros, helpers estáticos, Jakarta EE / JAX-RS.
# ======================================================================
TEMPLATES += [
    # ---------------- CWE-89 ----------------
    _t("java-x-sqli-01", "CWE-89", r'''
@Path("/<<entity>>")
@GET
@Produces(MediaType.APPLICATION_JSON)
public List<<<Entity>>> byCategory(@QueryParam("category") String category) {
    <<noise>>
    return em.createNativeQuery("SELECT * FROM <<entity>> WHERE category = '" + category + "'", <<Entity>>.class)
            .getResultList();
}
'''),
    _t("java-x-sqli-01-safe", "NONE", r'''
@Path("/<<entity>>")
@GET
@Produces(MediaType.APPLICATION_JSON)
public List<<<Entity>>> byCategory(@QueryParam("category") String category) {
    <<noise>>
    return em.createNativeQuery("SELECT * FROM <<entity>> WHERE category = ?1", <<Entity>>.class)
            .setParameter(1, category)
            .getResultList();
}
''', pair="CWE-89"),
    _t("java-x-sqli-02", "CWE-89", r'''
@Repository
public Flux<<<Entity>>> findByFilter(String column, String <<inputVar>>) {
    <<noise>>
    return databaseClient.sql("SELECT * FROM <<entity>> WHERE " + column + " = '" + <<inputVar>> + "'")
            .map((row, meta) -> <<Entity>>.fromRow(row))
            .all();
}
'''),
    _t("java-x-sqli-02-safe", "NONE", r'''
@Repository
public Flux<<<Entity>>> findBy<<Field>>(String <<inputVar>>) {
    <<noise>>
    return databaseClient.sql("SELECT * FROM <<entity>> WHERE <<field>> = :value")
            .bind("value", <<inputVar>>)
            .map((row, meta) -> <<Entity>>.fromRow(row))
            .all();
}
''', pair="CWE-89"),
    _t("java-x-sqli-03", "CWE-89", r'''
@Service
@Transactional
public int archiveOlderThan(String days, String status) {
    String update = new StringBuilder("UPDATE <<entity>> SET archived = true WHERE status = '")
            .append(status).append("' AND created_at < now() - interval '")
            .append(days).append(" days'").toString();
    <<noise>>
    return jdbcTemplate.update(update);
}
'''),
    _t("java-x-sqli-03-safe", "NONE", r'''
@Service
@Transactional
public int archiveOlderThan(int days, String status) {
    String update = "UPDATE <<entity>> SET archived = true WHERE status = :status "
            + "AND created_at < now() - make_interval(days => :days)";
    <<noise>>
    return namedJdbc.update(update, new MapSqlParameterSource()
            .addValue("status", status)
            .addValue("days", days));
}
''', pair="CWE-89"),

    # ---------------- CWE-78 ----------------
    _t("java-x-cmdi-01", "CWE-78", r'''
public final class ArchiveUtils {
    public static void extract(String archiveName, String targetDir) throws IOException, InterruptedException {
        String cmd = "tar -xzf " + archiveName + " -C " + targetDir;
        <<noise>>
        Runtime.getRuntime().exec(new String[] {"/bin/bash", "-c", cmd}).waitFor();
    }
}
'''),
    _t("java-x-cmdi-01-safe", "NONE", r'''
public final class ArchiveUtils {
    public static void extract(Path archive, Path targetDir) throws IOException, InterruptedException {
        <<noise>>
        Process p = new ProcessBuilder("tar", "-xzf", archive.toString(), "-C", targetDir.toString())
                .redirectErrorStream(true)
                .start();
        p.waitFor(60, TimeUnit.SECONDS);
    }
}
''', pair="CWE-78"),
    _t("java-x-cmdi-02", "CWE-78", r'''
@Path("/diagnostics")
@POST
public Response nslookup(@FormParam("domain") String domain) throws IOException {
    <<noise>>
    Process proc = Runtime.getRuntime().exec("nslookup " + domain);
    String out = new String(proc.getInputStream().readAllBytes());
    return Response.ok(out).build();
}
'''),
    _t("java-x-cmdi-02-safe", "NONE", r'''
@Path("/diagnostics")
@POST
public Response nslookup(@FormParam("domain") String domain) throws IOException {
    if (!InternetDomainName.isValid(domain)) {
        return Response.status(Response.Status.BAD_REQUEST).build();
    }
    <<noise>>
    InetAddress[] addresses = InetAddress.getAllByName(domain);
    return Response.ok(Arrays.stream(addresses).map(InetAddress::getHostAddress).toList()).build();
}
''', pair="CWE-78"),
    _t("java-x-cmdi-03", "CWE-78", r'''
@Service
public Mono<String> generateThumbnail(String imagePath, String size) {
    return Mono.fromCallable(() -> {
        <<noise>>
        Process p = new ProcessBuilder("bash", "-c", "convert " + imagePath + " -resize " + size + " /tmp/thumb.png")
                .start();
        return p.waitFor() == 0 ? "/tmp/thumb.png" : null;
    }).subscribeOn(Schedulers.boundedElastic());
}
'''),
    _t("java-x-cmdi-03-safe", "NONE", r'''
@Service
public Mono<Path> generateThumbnail(Path image, int width, int height) {
    return Mono.fromCallable(() -> {
        Path out = Files.createTempFile("thumb-", ".png");
        BufferedImage src = ImageIO.read(image.toFile());
        BufferedImage dst = Scalr.resize(src, Math.min(width, 512), Math.min(height, 512));
        <<noise>>
        ImageIO.write(dst, "png", out.toFile());
        return out;
    }).subscribeOn(Schedulers.boundedElastic());
}
''', pair="CWE-78"),

    # ---------------- CWE-22 ----------------
    _t("java-x-path-01", "CWE-22", r'''
@Path("/exports")
@GET
@Path("{file}")
public Response export(@PathParam("file") String file) {
    <<noise>>
    java.nio.file.Path p = java.nio.file.Path.of(exportDir, file);
    return Response.ok(p.toFile(), MediaType.APPLICATION_OCTET_STREAM).build();
}
'''),
    _t("java-x-path-01-safe", "NONE", r'''
@Path("/exports")
@GET
@Path("{file}")
public Response export(@PathParam("file") String file) {
    java.nio.file.Path base = java.nio.file.Path.of(exportDir).normalize();
    java.nio.file.Path p = base.resolve(file).normalize();
    if (!p.startsWith(base) || !Files.isRegularFile(p)) {
        return Response.status(Response.Status.NOT_FOUND).build();
    }
    <<noise>>
    return Response.ok(p.toFile(), MediaType.APPLICATION_OCTET_STREAM).build();
}
''', pair="CWE-22"),
    _t("java-x-path-02", "CWE-22", r'''
@Service
public void unzip(InputStream zipStream, Path dest) throws IOException {
    try (ZipInputStream zis = new ZipInputStream(zipStream)) {
        ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            Path out = dest.resolve(entry.getName());
            <<noise>>
            Files.createDirectories(out.getParent());
            Files.copy(zis, out, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
'''),
    _t("java-x-path-02-safe", "NONE", r'''
@Service
public void unzip(InputStream zipStream, Path dest) throws IOException {
    Path root = dest.toAbsolutePath().normalize();
    try (ZipInputStream zis = new ZipInputStream(zipStream)) {
        ZipEntry entry;
        while ((entry = zis.getNextEntry()) != null) {
            Path out = root.resolve(entry.getName()).normalize();
            if (!out.startsWith(root)) {
                throw new IOException("entry outside target dir");
            }
            Files.createDirectories(out.getParent());
            Files.copy(zis, out, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
''', pair="CWE-22"),
    _t("java-x-path-03", "CWE-22", r'''
@GetMapping("/static/docs")
public Mono<ResponseEntity<byte[]>> doc(@RequestParam String page) {
    <<noise>>
    return Mono.fromCallable(() -> Files.readAllBytes(Paths.get(docsRoot + "/" + page + ".html")))
            .map(bytes -> ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(bytes));
}
'''),
    _t("java-x-path-03-safe", "NONE", r'''
private static final Map<String, String> PAGES = Map.of("intro", "intro.html", "faq", "faq.html", "terms", "terms.html");

@GetMapping("/static/docs")
public Mono<ResponseEntity<byte[]>> doc(@RequestParam String page) {
    String fileName = PAGES.getOrDefault(page, "intro.html");
    <<noise>>
    return Mono.fromCallable(() -> Files.readAllBytes(Paths.get(docsRoot, fileName)))
            .map(bytes -> ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(bytes));
}
''', pair="CWE-22"),

    # ---------------- CWE-639 ----------------
    _t("java-x-idor-01", "CWE-639", r'''
@Service
public InvoicePdf downloadInvoice(Long invoiceId, Long currentUserId) {
    log.info("user {} downloads invoice {}", currentUserId, invoiceId);
    Invoice invoice = invoiceRepository.findById(invoiceId).orElseThrow(NotFoundException::new);
    <<noise>>
    return pdfRenderer.render(invoice);
}
'''),
    _t("java-x-idor-01-safe", "NONE", r'''
@Service
public InvoicePdf downloadInvoice(Long invoiceId, Long currentUserId) {
    Invoice invoice = invoiceRepository.findById(invoiceId).orElseThrow(NotFoundException::new);
    if (!invoice.getCustomerId().equals(currentUserId)) {
        throw new AccessDeniedException("invoice belongs to another customer");
    }
    <<noise>>
    return pdfRenderer.render(invoice);
}
''', pair="CWE-639"),
    _t("java-x-idor-02", "CWE-639", r'''
@GetMapping("/users/{userId}/<<entity>>")
public Flux<<<Entity>>Dto> listForUser(@PathVariable String userId, @AuthenticationPrincipal Jwt jwt) {
    <<noise>>
    return <<entity_s>>Repository.findAllByUserId(userId).map(mapper::toDto);
}
'''),
    _t("java-x-idor-02-safe", "NONE", r'''
@GetMapping("/users/{userId}/<<entity>>")
public Flux<<<Entity>>Dto> listForUser(@PathVariable String userId, @AuthenticationPrincipal Jwt jwt) {
    if (!userId.equals(jwt.getSubject())) {
        return Flux.error(new ResponseStatusException(HttpStatus.FORBIDDEN));
    }
    <<noise>>
    return <<entity_s>>Repository.findAllByUserId(userId).map(mapper::toDto);
}
''', pair="CWE-639"),
    _t("java-x-idor-03", "CWE-639", r'''
@Path("/<<entity>>")
@PUT
@Path("{id}/cancel")
@RolesAllowed("CUSTOMER")
public Response cancel(@PathParam("id") long id, @Context SecurityContext sc) {
    <<Entity>> e = <<entity_s>>Dao.find(id);
    <<noise>>
    e.setStatus("CANCELLED");
    <<entity_s>>Dao.update(e);
    return Response.noContent().build();
}
'''),
    _t("java-x-idor-03-safe", "NONE", r'''
@Path("/<<entity>>")
@PUT
@Path("{id}/cancel")
@RolesAllowed("CUSTOMER")
public Response cancel(@PathParam("id") long id, @Context SecurityContext sc) {
    <<Entity>> e = <<entity_s>>Dao.findByIdAndOwner(id, sc.getUserPrincipal().getName());
    if (e == null) {
        return Response.status(Response.Status.NOT_FOUND).build();
    }
    <<noise>>
    e.setStatus("CANCELLED");
    <<entity_s>>Dao.update(e);
    return Response.noContent().build();
}
''', pair="CWE-639"),

    # ---------------- CWE-285 ----------------
    _t("java-x-authz-01", "CWE-285", r'''
@Path("/admin")
@POST
@Path("/users/{id}/disable")
public Response disableUser(@PathParam("id") long id) {
    <<noise>>
    userService.disable(id);
    return Response.ok().build();
}
'''),
    _t("java-x-authz-01-safe", "NONE", r'''
@Path("/admin")
@POST
@Path("/users/{id}/disable")
@RolesAllowed("ADMIN")
public Response disableUser(@PathParam("id") long id) {
    <<noise>>
    userService.disable(id);
    return Response.ok().build();
}
''', pair="CWE-285"),
    _t("java-x-authz-02", "CWE-285", r'''
@Bean
public SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http) {
    <<noise>>
    return http
            .authorizeExchange(ex -> ex
                    .pathMatchers("/api/**").authenticated()
                    .pathMatchers("/management/**").permitAll()
                    .anyExchange().permitAll())
            .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
            .build();
}
'''),
    _t("java-x-authz-02-safe", "NONE", r'''
@Bean
public SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http) {
    <<noise>>
    return http
            .authorizeExchange(ex -> ex
                    .pathMatchers("/api/**").authenticated()
                    .pathMatchers("/management/**").hasAuthority("SCOPE_ops")
                    .anyExchange().denyAll())
            .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
            .build();
}
''', pair="CWE-285"),
    _t("java-x-authz-03", "CWE-285", r'''
@RestController
@PostMapping("/refunds/{paymentId}/approve")
public RefundDto approveRefund(@PathVariable Long paymentId, Authentication auth) {
    log.info("refund approval by {}", auth.getName());
    <<noise>>
    return refundService.approve(paymentId, auth.getName());
}
'''),
    _t("java-x-authz-03-safe", "NONE", r'''
@RestController
@PostMapping("/refunds/{paymentId}/approve")
public RefundDto approveRefund(@PathVariable Long paymentId, Authentication auth) {
    boolean supervisor = auth.getAuthorities().stream()
            .anyMatch(a -> a.getAuthority().equals("ROLE_FINANCE_SUPERVISOR"));
    if (!supervisor) {
        throw new AccessDeniedException("finance supervisor required");
    }
    <<noise>>
    return refundService.approve(paymentId, auth.getName());
}
''', pair="CWE-285"),

    # ---------------- CWE-915 ----------------
    _t("java-x-mass-01", "CWE-915", r'''
@Service
@Transactional
public Account updateAccount(Long id, Map<String, Object> changes) throws JsonMappingException {
    Account account = accountRepository.findById(id).orElseThrow();
    <<noise>>
    objectMapper.updateValue(account, changes);
    return accountRepository.save(account);
}
'''),
    _t("java-x-mass-01-safe", "NONE", r'''
private static final Set<String> EDITABLE = Set.of("displayName", "phone", "locale");

@Service
@Transactional
public Account updateAccount(Long id, Map<String, Object> changes) throws JsonMappingException {
    Account account = accountRepository.findById(id).orElseThrow();
    Map<String, Object> allowed = changes.entrySet().stream()
            .filter(e -> EDITABLE.contains(e.getKey()))
            .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    <<noise>>
    objectMapper.updateValue(account, allowed);
    return accountRepository.save(account);
}
''', pair="CWE-915"),
    _t("java-x-mass-02", "CWE-915", r'''
@Path("/<<entity>>")
@POST
@Consumes(MediaType.APPLICATION_JSON)
public Response create(<<Entity>> entity, @Context SecurityContext sc) {
    <<noise>>
    entityManager.persist(entity);
    return Response.status(Response.Status.CREATED).entity(entity).build();
}
'''),
    _t("java-x-mass-02-safe", "NONE", r'''
@Path("/<<entity>>")
@POST
@Consumes(MediaType.APPLICATION_JSON)
public Response create(@Valid Create<<Entity>>Request req, @Context SecurityContext sc) {
    <<Entity>> entity = new <<Entity>>();
    entity.set<<Field>>(req.<<field>>());
    entity.setOwner(sc.getUserPrincipal().getName());
    <<noise>>
    entityManager.persist(entity);
    return Response.status(Response.Status.CREATED).entity(<<Entity>>Dto.from(entity)).build();
}
''', pair="CWE-915"),
    _t("java-x-mass-03", "CWE-915", r'''
@PostMapping("/signup")
public Mono<UserDto> signup(@RequestBody Mono<User> body) {
    return body.flatMap(user -> {
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        <<noise>>
        return userRepository.save(user);
    }).map(UserDto::from);
}
'''),
    _t("java-x-mass-03-safe", "NONE", r'''
@PostMapping("/signup")
public Mono<UserDto> signup(@Valid @RequestBody Mono<SignupRequest> body) {
    return body.flatMap(req -> {
        User user = new User(req.email(), passwordEncoder.encode(req.password()));
        user.setRole("CUSTOMER");
        <<noise>>
        return userRepository.save(user);
    }).map(UserDto::from);
}
''', pair="CWE-915"),

    # ---------------- CWE-798 ----------------
    _t("java-x-secret-01", "CWE-798", r'''
@Bean
public AmazonS3 s3Client() {
    BasicAWSCredentials creds = new BasicAWSCredentials("<<secret>>", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY");
    <<noise>>
    return AmazonS3ClientBuilder.standard()
            .withRegion(Regions.US_EAST_1)
            .withCredentials(new AWSStaticCredentialsProvider(creds))
            .build();
}
'''),
    _t("java-x-secret-01-safe", "NONE", r'''
@Bean
public S3Client s3Client() {
    <<noise>>
    return S3Client.builder()
            .region(Region.US_EAST_1)
            .credentialsProvider(DefaultCredentialsProvider.create())
            .build();
}
''', pair="CWE-798"),
    _t("java-x-secret-02", "CWE-798", r'''
@Component
public class ServiceAuthFilter extends OncePerRequestFilter {
    private static final String INTERNAL_API_KEY = "<<secret>>";

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (!INTERNAL_API_KEY.equals(req.getHeader("X-Api-Key"))) {
            res.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        chain.doFilter(req, res);
    }
}
'''),
    _t("java-x-secret-02-safe", "NONE", r'''
@Component
public class ServiceAuthFilter extends OncePerRequestFilter {
    private final byte[] apiKey;

    public ServiceAuthFilter(@Value("${internal.api-key}") String apiKey) {
        this.apiKey = apiKey.getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String header = Objects.requireNonNullElse(req.getHeader("X-Api-Key"), "");
        if (!MessageDigest.isEqual(apiKey, header.getBytes(StandardCharsets.UTF_8))) {
            res.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        chain.doFilter(req, res);
    }
}
''', pair="CWE-798"),
    _t("java-x-secret-03", "CWE-798", r'''
public final class MailConfig {
    public static Session smtpSession() {
        Properties props = new Properties();
        props.put("mail.smtp.host", "smtp.<<ext_host>>");
        props.put("mail.smtp.auth", "true");
        <<noise>>
        return Session.getInstance(props, new Authenticator() {
            protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication("noreply@<<ext_host>>", "<<password>>");
            }
        });
    }
}
'''),
    _t("java-x-secret-03-safe", "NONE", r'''
public final class MailConfig {
    public static Session smtpSession() {
        Properties props = new Properties();
        props.put("mail.smtp.host", System.getenv("SMTP_HOST"));
        props.put("mail.smtp.auth", "true");
        <<noise>>
        return Session.getInstance(props, new Authenticator() {
            protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication(System.getenv("SMTP_USER"), System.getenv("SMTP_PASSWORD"));
            }
        });
    }
}
''', pair="CWE-798"),

    # ---------------- CWE-287 ----------------
    _t("java-x-auth-01", "CWE-287", r'''
@Component
public class JwtAuthFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String token = req.getHeader("Authorization").replace("Bearer ", "");
        DecodedJWT jwt = JWT.decode(token);
        <<noise>>
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(jwt.getSubject(), null, List.of()));
        chain.doFilter(req, res);
    }
}
'''),
    _t("java-x-auth-01-safe", "NONE", r'''
@Component
public class JwtAuthFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String token = req.getHeader("Authorization").replace("Bearer ", "");
        DecodedJWT jwt = JWT.require(Algorithm.HMAC256(jwtSecret)).withIssuer("<<host>>").build().verify(token);
        <<noise>>
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(jwt.getSubject(), null, List.of()));
        chain.doFilter(req, res);
    }
}
''', pair="CWE-287"),
    _t("java-x-auth-02", "CWE-287", r'''
@Service
public Optional<User> authenticate(String username, String password) throws NoSuchAlgorithmException {
    String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(password.getBytes()));
    <<noise>>
    return userRepository.findByUsername(username)
            .filter(u -> u.getPasswordHash() == null || u.getPasswordHash().equals(sha) || password.equals(u.getTempPassword()));
}
'''),
    _t("java-x-auth-02-safe", "NONE", r'''
@Service
public Optional<User> authenticate(String username, String password) {
    <<noise>>
    return userRepository.findByUsername(username)
            .filter(User::isEnabled)
            .filter(u -> passwordEncoder.matches(password, u.getPasswordHash()));
}
''', pair="CWE-287"),
    _t("java-x-auth-03", "CWE-287", r'''
@Bean
public ReactiveJwtDecoder jwtDecoder() {
    <<noise>>
    return token -> Mono.fromCallable(() -> {
        JWT parsed = JWTParser.parse(token);
        Map<String, Object> claims = parsed.getJWTClaimsSet().getClaims();
        return Jwt.withTokenValue(token).header("alg", "none").claims(c -> c.putAll(claims)).build();
    });
}
'''),
    _t("java-x-auth-03-safe", "NONE", r'''
@Bean
public ReactiveJwtDecoder jwtDecoder(@Value("${auth.jwks-uri}") String jwksUri) {
    NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder.withJwkSetUri(jwksUri).build();
    <<noise>>
    decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer("https://auth.<<ext_host>>"));
    return decoder;
}
''', pair="CWE-287"),

    # ---------------- CWE-16 ----------------
    _t("java-x-misconf-01", "CWE-16", r'''
@Configuration
@Override
public void addCorsMappings(CorsRegistry registry) {
    <<noise>>
    registry.addMapping("/**")
            .allowedOriginPatterns("*")
            .allowedMethods("*")
            .allowCredentials(true);
}
'''),
    _t("java-x-misconf-01-safe", "NONE", r'''
@Configuration
@Override
public void addCorsMappings(CorsRegistry registry) {
    <<noise>>
    registry.addMapping("/api/**")
            .allowedOrigins(allowedOrigins.toArray(String[]::new))
            .allowedMethods("GET", "POST", "PUT", "DELETE")
            .allowCredentials(true);
}
''', pair="CWE-16"),
    _t("java-x-misconf-02", "CWE-16", r'''
@Bean
public SecurityWebFilterChain webFilterChain(ServerHttpSecurity http) {
    <<noise>>
    return http.csrf(ServerHttpSecurity.CsrfSpec::disable)
            .headers(h -> h.frameOptions(ServerHttpSecurity.HeaderSpec.FrameOptionsSpec::disable)
                    .contentSecurityPolicy(csp -> csp.policyDirectives("default-src *")))
            .authorizeExchange(ex -> ex.anyExchange().authenticated())
            .formLogin(Customizer.withDefaults())
            .build();
}
'''),
    _t("java-x-misconf-02-safe", "NONE", r'''
@Bean
public SecurityWebFilterChain webFilterChain(ServerHttpSecurity http) {
    <<noise>>
    return http.csrf(Customizer.withDefaults())
            .headers(h -> h.contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'")))
            .authorizeExchange(ex -> ex.anyExchange().authenticated())
            .formLogin(Customizer.withDefaults())
            .build();
}
''', pair="CWE-16"),
    _t("java-x-misconf-03", "CWE-16", r'''
@Provider
public class CorsFilter implements ContainerResponseFilter {
    @Override
    public void filter(ContainerRequestContext req, ContainerResponseContext res) {
        res.getHeaders().add("Access-Control-Allow-Origin", req.getHeaderString("Origin"));
        res.getHeaders().add("Access-Control-Allow-Credentials", "true");
        res.getHeaders().add("Access-Control-Allow-Methods", "*");
    }
}
'''),
    _t("java-x-misconf-03-safe", "NONE", r'''
@Provider
public class CorsFilter implements ContainerResponseFilter {
    private static final Set<String> ORIGINS = Set.of("https://app.<<ext_host>>", "https://admin.<<ext_host>>");

    @Override
    public void filter(ContainerRequestContext req, ContainerResponseContext res) {
        String origin = req.getHeaderString("Origin");
        if (origin != null && ORIGINS.contains(origin)) {
            res.getHeaders().add("Access-Control-Allow-Origin", origin);
            res.getHeaders().add("Vary", "Origin");
        }
    }
}
''', pair="CWE-16"),

    # ---------------- CWE-918 ----------------
    _t("java-x-ssrf-01", "CWE-918", r'''
@Service
public Mono<byte[]> importFromUrl(ImportRequest req) {
    <<noise>>
    return WebClient.create()
            .get()
            .uri(req.sourceUrl())
            .retrieve()
            .bodyToMono(byte[].class);
}
'''),
    _t("java-x-ssrf-01-safe", "NONE", r'''
@Service
public Mono<byte[]> importFromUrl(ImportRequest req) {
    URI uri = URI.create(req.sourceUrl());
    if (!"https".equals(uri.getScheme()) || !importHosts.contains(uri.getHost())) {
        return Mono.error(new IllegalArgumentException("source not allowed"));
    }
    <<noise>>
    return webClient.get().uri(uri).retrieve().bodyToMono(byte[].class);
}
''', pair="CWE-918"),
    _t("java-x-ssrf-02", "CWE-918", r'''
@Path("/proxy")
@GET
public Response proxy(@QueryParam("target") String target) {
    <<noise>>
    String body = ClientBuilder.newClient().target(target).request().get(String.class);
    return Response.ok(body).build();
}
'''),
    _t("java-x-ssrf-02-safe", "NONE", r'''
@Path("/proxy")
@GET
public Response proxy(@QueryParam("resource") String resource) {
    if (!resource.matches("[a-z0-9-]{1,40}")) {
        return Response.status(Response.Status.BAD_REQUEST).build();
    }
    <<noise>>
    String body = client.target("http://<<host>>:<<port>>").path("catalog").path(resource).request().get(String.class);
    return Response.ok(body).build();
}
''', pair="CWE-918"),
    _t("java-x-ssrf-03", "CWE-918", r'''
public final class HttpHelper {
    private static final HttpClient CLIENT = HttpClient.newHttpClient();

    public static String get(String url) throws IOException, InterruptedException {
        <<noise>>
        HttpRequest req = HttpRequest.newBuilder(URI.create(url)).GET().build();
        return CLIENT.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }
}
'''),
    _t("java-x-ssrf-03-safe", "NONE", r'''
public final class HttpHelper {
    private static final HttpClient CLIENT = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    public static String get(String url) throws IOException, InterruptedException {
        URI uri = URI.create(url);
        InetAddress addr = InetAddress.getByName(uri.getHost());
        if (addr.isLoopbackAddress() || addr.isSiteLocalAddress() || addr.isLinkLocalAddress()) {
            throw new IllegalArgumentException("private address not allowed");
        }
        <<noise>>
        return CLIENT.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.ofString()).body();
    }
}
''', pair="CWE-918"),

    # ---------------- CWE-327 ----------------
    _t("java-x-crypto-01", "CWE-327", r'''
public final class TokenUtils {
    public static String apiKeyFingerprint(String apiKey) {
        <<noise>>
        return DigestUtils.md5Hex(apiKey);
    }
}
'''),
    _t("java-x-crypto-01-safe", "NONE", r'''
public final class TokenUtils {
    public static String apiKeyFingerprint(String apiKey) {
        <<noise>>
        return DigestUtils.sha256Hex(apiKey);
    }
}
''', pair="CWE-327"),
    _t("java-x-crypto-02", "CWE-327", r'''
@Service
public String encryptCardNumber(String pan) throws GeneralSecurityException {
    SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
    cipher.init(Cipher.ENCRYPT_MODE, key);
    <<noise>>
    return Base64.getEncoder().encodeToString(cipher.doFinal(pan.getBytes(StandardCharsets.UTF_8)));
}
'''),
    _t("java-x-crypto-02-safe", "NONE", r'''
@Service
public String encryptCardNumber(String pan) throws GeneralSecurityException {
    SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
    byte[] iv = new byte[12];
    secureRandom.nextBytes(iv);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
    <<noise>>
    byte[] ct = cipher.doFinal(pan.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(iv) + ":" + Base64.getEncoder().encodeToString(ct);
}
''', pair="CWE-327"),
    _t("java-x-crypto-03", "CWE-327", r'''
@Service
public String createSessionId() {
    long seed = System.currentTimeMillis();
    Random rnd = new Random(seed);
    <<noise>>
    return Long.toHexString(rnd.nextLong()) + Long.toHexString(rnd.nextLong());
}
'''),
    _t("java-x-crypto-03-safe", "NONE", r'''
@Service
public String createSessionId() {
    byte[] bytes = new byte[24];
    SECURE_RANDOM.nextBytes(bytes);
    <<noise>>
    return HexFormat.of().formatHex(bytes);
}
''', pair="CWE-327"),

    # ---------------- CWE-295 ----------------
    _t("java-x-tls-01", "CWE-295", r'''
@Bean
public WebClient partnerWebClient() throws SSLException {
    SslContext ssl = SslContextBuilder.forClient()
            .trustManager(InsecureTrustManagerFactory.INSTANCE)
            .build();
    HttpClient http = HttpClient.create().secure(s -> s.sslContext(ssl));
    <<noise>>
    return WebClient.builder().baseUrl("https://<<ext_host>>")
            .clientConnector(new ReactorClientHttpConnector(http)).build();
}
'''),
    _t("java-x-tls-01-safe", "NONE", r'''
@Bean
public WebClient partnerWebClient() throws SSLException {
    SslContext ssl = SslContextBuilder.forClient()
            .trustManager(new File("/etc/certs/partner-ca.pem"))
            .build();
    HttpClient http = HttpClient.create().secure(s -> s.sslContext(ssl));
    <<noise>>
    return WebClient.builder().baseUrl("https://<<ext_host>>")
            .clientConnector(new ReactorClientHttpConnector(http)).build();
}
''', pair="CWE-295"),
    _t("java-x-tls-02", "CWE-295", r'''
@Bean
public CloseableHttpClient httpClient() throws Exception {
    SSLContext ctx = SSLContextBuilder.create().loadTrustMaterial(null, (chain, authType) -> true).build();
    <<noise>>
    return HttpClients.custom()
            .setSSLSocketFactory(new SSLConnectionSocketFactory(ctx, NoopHostnameVerifier.INSTANCE))
            .build();
}
'''),
    _t("java-x-tls-02-safe", "NONE", r'''
@Bean
public CloseableHttpClient httpClient() throws Exception {
    SSLContext ctx = SSLContextBuilder.create()
            .loadTrustMaterial(new File(truststorePath), truststorePassword.toCharArray())
            .build();
    <<noise>>
    return HttpClients.custom()
            .setSSLSocketFactory(new SSLConnectionSocketFactory(ctx))
            .build();
}
''', pair="CWE-295"),
    _t("java-x-tls-03", "CWE-295", r'''
public final class LegacyClient {
    public static Client build() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] { new TrustAllManager() }, null);
        <<noise>>
        return ClientBuilder.newBuilder().sslContext(ctx).hostnameVerifier((h, s) -> true).build();
    }
}
'''),
    _t("java-x-tls-03-safe", "NONE", r'''
public final class LegacyClient {
    public static Client build(KeyStore trustStore) throws Exception {
        <<noise>>
        return ClientBuilder.newBuilder()
                .trustStore(trustStore)
                .connectTimeout(5, TimeUnit.SECONDS)
                .build();
    }
}
''', pair="CWE-295"),

    # ---------------- CWE-502 ----------------
    _t("java-x-deser-01", "CWE-502", r'''
@Service
public Session restoreSession(String cookieValue) throws IOException, ClassNotFoundException {
    byte[] raw = Base64.getDecoder().decode(cookieValue);
    <<noise>>
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
        return (Session) in.readObject();
    }
}
'''),
    _t("java-x-deser-01-safe", "NONE", r'''
@Service
public Session restoreSession(String cookieValue) {
    <<noise>>
    String sessionId = cookieValue.matches("[A-Za-z0-9_-]{20,64}") ? cookieValue : null;
    return sessionId == null ? Session.anonymous() : sessionStore.find(sessionId).orElse(Session.anonymous());
}
''', pair="CWE-502"),
    _t("java-x-deser-02", "CWE-502", r'''
@Bean
public ObjectMapper objectMapper() {
    ObjectMapper mapper = new ObjectMapper();
    <<noise>>
    mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.EVERYTHING);
    return mapper;
}
'''),
    _t("java-x-deser-02-safe", "NONE", r'''
@Bean
public ObjectMapper objectMapper() {
    PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
            .allowIfSubType("com.<<svc>>.events.")
            .build();
    <<noise>>
    return JsonMapper.builder().polymorphicTypeValidator(ptv).build();
}
''', pair="CWE-502"),
    _t("java-x-deser-03", "CWE-502", r'''
@KafkaListener(topics = "<<entity>>-commands")
public void onMessage(byte[] payload) throws Exception {
    <<noise>>
    Object cmd = new Yaml().load(new String(payload, StandardCharsets.UTF_8));
    commandBus.dispatch(cmd);
}
'''),
    _t("java-x-deser-03-safe", "NONE", r'''
@KafkaListener(topics = "<<entity>>-commands")
public void onMessage(byte[] payload) throws Exception {
    <<noise>>
    <<Entity>>Command cmd = new Yaml(new Constructor(<<Entity>>Command.class, new LoaderOptions()))
            .load(new String(payload, StandardCharsets.UTF_8));
    commandBus.dispatch(cmd);
}
''', pair="CWE-502"),

    # ---------------- CWE-532 ----------------
    _t("java-x-log-01", "CWE-532", r'''
@Component
public class RequestLoggingFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        log.info("{} {} authorization={} cookie={}", req.getMethod(), req.getRequestURI(),
                req.getHeader("Authorization"), req.getHeader("Cookie"));
        chain.doFilter(req, res);
    }
}
'''),
    _t("java-x-log-01-safe", "NONE", r'''
@Component
public class RequestLoggingFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        long start = System.nanoTime();
        chain.doFilter(req, res);
        log.info("{} {} status={} took={}ms", req.getMethod(), req.getRequestURI(), res.getStatus(),
                (System.nanoTime() - start) / 1_000_000);
    }
}
''', pair="CWE-532"),
    _t("java-x-log-02", "CWE-532", r'''
@Service
public TokenPair refresh(String refreshToken) {
    logger.debug("refreshing session with token {}", refreshToken);
    <<noise>>
    TokenPair pair = tokenService.rotate(refreshToken);
    logger.debug("issued access token {}", pair.accessToken());
    return pair;
}
'''),
    _t("java-x-log-02-safe", "NONE", r'''
@Service
public TokenPair refresh(String refreshToken) {
    <<noise>>
    TokenPair pair = tokenService.rotate(refreshToken);
    logger.debug("session refreshed for subject {}", pair.subject());
    return pair;
}
''', pair="CWE-532"),
    _t("java-x-log-03", "CWE-532", r'''
@PostMapping("/<<entity>>/kyc")
public Mono<Void> submitKyc(@RequestBody KycRequest req) {
    log.info("KYC submitted: {}", req);
    <<noise>>
    return kycService.submit(req);
}

public record KycRequest(String fullName, String ssn, String dateOfBirth, String bankAccount) {}
'''),
    _t("java-x-log-03-safe", "NONE", r'''
@PostMapping("/<<entity>>/kyc")
public Mono<Void> submitKyc(@RequestBody KycRequest req) {
    log.info("KYC submitted for customer {}", req.customerId());
    <<noise>>
    return kycService.submit(req);
}

public record KycRequest(String customerId, String fullName, String ssn, String dateOfBirth) {
    @Override
    public String toString() { return "KycRequest[customerId=" + customerId + "]"; }
}
''', pair="CWE-532"),

    # ---------------- CWE-755 ----------------
    _t("java-x-exc-01", "CWE-755", r'''
@Provider
public class GenericExceptionMapper implements ExceptionMapper<Throwable> {
    @Override
    public Response toResponse(Throwable ex) {
        StringWriter sw = new StringWriter();
        ex.printStackTrace(new PrintWriter(sw));
        return Response.serverError().entity(sw.toString()).type(MediaType.TEXT_PLAIN).build();
    }
}
'''),
    _t("java-x-exc-01-safe", "NONE", r'''
@Provider
public class GenericExceptionMapper implements ExceptionMapper<Throwable> {
    @Override
    public Response toResponse(Throwable ex) {
        LOG.error("unhandled exception", ex);
        return Response.serverError()
                .entity(Map.of("error", "internal_error"))
                .type(MediaType.APPLICATION_JSON).build();
    }
}
''', pair="CWE-755"),
    _t("java-x-exc-02", "CWE-755", r'''
@Service
public Mono<Boolean> isTokenRevoked(String jti) {
    <<noise>>
    return revocationClient.check(jti)
            .timeout(Duration.ofMillis(300))
            .onErrorReturn(false);
}
'''),
    _t("java-x-exc-02-safe", "NONE", r'''
@Service
public Mono<Boolean> isTokenRevoked(String jti) {
    <<noise>>
    return revocationClient.check(jti)
            .timeout(Duration.ofMillis(300))
            .doOnError(e -> log.warn("revocation check failed for jti {}", jti))
            .onErrorReturn(true);
}
''', pair="CWE-755"),
    _t("java-x-exc-03", "CWE-755", r'''
@Transactional
public void applyDiscount(Long orderId, String couponCode) {
    Order order = orderRepository.findById(orderId).orElseThrow();
    try {
        couponValidator.validate(couponCode, order.getCustomerId());
    } catch (Throwable t) {
        // continue
    }
    <<noise>>
    order.applyCoupon(couponCode);
}
'''),
    _t("java-x-exc-03-safe", "NONE", r'''
@Transactional
public void applyDiscount(Long orderId, String couponCode) {
    Order order = orderRepository.findById(orderId).orElseThrow();
    try {
        couponValidator.validate(couponCode, order.getCustomerId());
    } catch (InvalidCouponException e) {
        log.info("coupon rejected for order {}: {}", orderId, e.getReason());
        throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid coupon");
    }
    <<noise>>
    order.applyCoupon(couponCode);
}
''', pair="CWE-755"),

    # ---------------- CWE-770 ----------------
    _t("java-x-dos-01", "CWE-770", r'''
public interface <<Entity>>Repository extends JpaRepository<<<Entity>>, Long> {

    @Query(value = "SELECT * FROM <<entity>> WHERE <<field>> = :value LIMIT :limit", nativeQuery = true)
    List<<<Entity>>> findLatest(@Param("value") String value, @Param("limit") int limit);
}
'''),
    _t("java-x-dos-01-safe", "NONE", r'''
public interface <<Entity>>Repository extends JpaRepository<<<Entity>>, Long> {

    @Query(value = "SELECT * FROM <<entity>> WHERE <<field>> = :value LIMIT LEAST(:limit, <<num>>)", nativeQuery = true)
    List<<<Entity>>> findLatest(@Param("value") String value, @Param("limit") int limit);
}
''', pair="CWE-770"),
    _t("java-x-dos-02", "CWE-770", r'''
@Path("/<<entity>>")
@GET
public List<<<Entity>>Dto> list(@QueryParam("offset") int offset, @QueryParam("limit") int limit) {
    <<noise>>
    return em.createQuery("SELECT e FROM <<Entity>> e ORDER BY e.id", <<Entity>>.class)
            .setFirstResult(offset).setMaxResults(limit)
            .getResultStream().map(<<Entity>>Dto::from).toList();
}
'''),
    _t("java-x-dos-02-safe", "NONE", r'''
@Path("/<<entity>>")
@GET
public List<<<Entity>>Dto> list(@QueryParam("offset") @Min(0) int offset,
                               @QueryParam("limit") @DefaultValue("20") @Max(100) int limit) {
    <<noise>>
    return em.createQuery("SELECT e FROM <<Entity>> e ORDER BY e.id", <<Entity>>.class)
            .setFirstResult(offset).setMaxResults(Math.min(limit, 100))
            .getResultStream().map(<<Entity>>Dto::from).toList();
}
''', pair="CWE-770"),
    _t("java-x-dos-03", "CWE-770", r'''
@PostMapping("/<<entity>>/batch")
public Flux<<<Entity>>Dto> batchCreate(@RequestBody Flux<Create<<Entity>>Request> requests) {
    <<noise>>
    return requests
            .flatMap(req -> <<entity_s>>Service.create(req))
            .map(<<Entity>>Dto::from);
}
'''),
    _t("java-x-dos-03-safe", "NONE", r'''
@PostMapping("/<<entity>>/batch")
public Flux<<<Entity>>Dto> batchCreate(@RequestBody Flux<Create<<Entity>>Request> requests) {
    <<noise>>
    return requests
            .take(<<num>>)
            .flatMap(req -> <<entity_s>>Service.create(req), 4)
            .map(<<Entity>>Dto::from);
}
''', pair="CWE-770"),

    # ---------------- NONE genéricas adicionales ----------------
    _t("java-xnone-01", "NONE", r'''
@Path("/<<entity>>")
@GET
@Path("{id}")
@RolesAllowed({"USER", "ADMIN"})
public Response get(@PathParam("id") long id, @Context SecurityContext sc) {
    <<noise>>
    return <<entity_s>>Service.findForOwner(id, sc.getUserPrincipal().getName())
            .map(e -> Response.ok(<<Entity>>Dto.from(e)).build())
            .orElse(Response.status(Response.Status.NOT_FOUND).build());
}
'''),
    _t("java-xnone-02", "NONE", r'''
@GetMapping(value = "/<<entity>>/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
public Flux<<<Entity>>Event> stream(@AuthenticationPrincipal Jwt jwt) {
    <<noise>>
    return eventBus.subscribe(jwt.getSubject())
            .filter(e -> e.ownerId().equals(jwt.getSubject()))
            .take(Duration.ofMinutes(<<num>>));
}
'''),
    _t("java-xnone-03", "NONE", r'''
public final class Slugify {
    private static final Pattern NON_ALNUM = Pattern.compile("[^a-z0-9]+");

    public static String of(String input) {
        String lower = Normalizer.normalize(input, Normalizer.Form.NFD).replaceAll("\\p{M}", "").toLowerCase(Locale.ROOT);
        return NON_ALNUM.matcher(lower).replaceAll("-").replaceAll("(^-|-$)", "");
    }
}
'''),
    _t("java-xnone-04", "NONE", r'''
@Component
public class <<Entity>>HealthIndicator implements HealthIndicator {
    @Override
    public Health health() {
        long pending = <<entity_s>>Repository.countByStatus("PENDING");
        <<noise>>
        return pending < 10_000 ? Health.up().withDetail("pending", pending).build()
                                : Health.down().withDetail("pending", pending).build();
    }
}
'''),
    _t("java-xnone-05", "NONE", r'''
@Service
@CircuitBreaker(name = "<<svc>>", fallbackMethod = "fallbackPrice")
public BigDecimal currentPrice(String sku) {
    <<noise>>
    return pricingClient.price(sku);
}

private BigDecimal fallbackPrice(String sku, Throwable t) {
    log.warn("pricing unavailable for sku {}", sku);
    return priceCache.lastKnown(sku).orElseThrow(() -> new PriceUnavailableException(sku));
}
'''),
    _t("java-xnone-06", "NONE", r'''
@ParameterizedTest
@CsvSource({"10,0.21,12.10", "0,0.21,0.00", "100,0,100.00"})
void computesGross(BigDecimal net, BigDecimal rate, BigDecimal expected) {
    <<noise>>
    assertThat(taxCalculator.gross(net, rate)).isEqualByComparingTo(expected);
}
'''),
    _t("java-xnone-07", "NONE", r'''
@Repository
public List<<<Entity>>Summary> summarizeByStatus(LocalDate from, LocalDate to) {
    String sql = "SELECT status, count(*) AS total FROM <<entity>> WHERE created_at BETWEEN ? AND ? GROUP BY status";
    <<noise>>
    return jdbcTemplate.query(sql,
            (rs, i) -> new <<Entity>>Summary(rs.getString("status"), rs.getLong("total")),
            from, to);
}
'''),
    _t("java-xnone-08", "NONE", r'''
@Configuration
@Bean
public CacheManager cacheManager(RedisConnectionFactory factory) {
    RedisCacheConfiguration cfg = RedisCacheConfiguration.defaultCacheConfig()
            .entryTtl(Duration.ofMinutes(<<num>>))
            .disableCachingNullValues();
    <<noise>>
    return RedisCacheManager.builder(factory).cacheDefaults(cfg).build();
}
'''),
    _t("java-xnone-09", "NONE", r'''
@Cacheable(cacheNames = "<<entity>>", key = "#<<idVar>>")
public <<Entity>>Dto findCached(Long <<idVar>>) {
    <<noise>>
    return repository.findById(<<idVar>>).map(<<Entity>>Dto::from)
            .orElseThrow(() -> new EntityNotFoundException("<<entity_s>> " + <<idVar>>));
}
'''),
    _t("java-xnone-10", "NONE", r'''
@Override
public void configure(HttpSecurity http) throws Exception {
    http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .headers(h -> h.httpStrictTransportSecurity(hsts -> hsts.maxAgeInSeconds(31536000)))
        .authorizeHttpRequests(a -> a.anyRequest().authenticated());
}
'''),
    _t("java-xnone-11", "NONE", r'''
@Service
public <<Entity>>Dto changeStatus(Long <<idVar>>, String newStatus) {
    <<Entity>> e = repository.findById(<<idVar>>).orElseThrow();
    if (!e.getStatus().canTransitionTo(newStatus)) {
        throw new IllegalStateException("invalid transition " + e.getStatus() + " -> " + newStatus);
    }
    <<noise>>
    e.setStatus(Status.valueOf(newStatus));
    eventPublisher.publishEvent(new <<Entity>>StatusChanged(e.getId(), newStatus));
    return <<Entity>>Dto.from(e);
}
'''),
    _t("java-xnone-12", "NONE", r'''
public Mono<ServerResponse> handleGet(ServerRequest request) {
    Long id = Long.valueOf(request.pathVariable("id"));
    <<noise>>
    return service.find(id)
            .flatMap(dto -> ServerResponse.ok().bodyValue(dto))
            .switchIfEmpty(ServerResponse.notFound().build());
}
'''),
    _t("java-xnone-13", "NONE", r'''
@Bean
public RouterFunction<ServerResponse> routes(<<Entity>>Handler handler) {
    return RouterFunctions.route()
            .GET("/<<entity>>/{id}", handler::handleGet)
            .POST("/<<entity>>", handler::handleCreate)
            .build();
}
'''),
    _t("java-xnone-14", "NONE", r'''
@Override
public boolean isValid(String value, ConstraintValidatorContext context) {
    if (value == null || value.isBlank()) {
        return true;
    }
    <<noise>>
    return value.length() <= 34 && IBAN_PATTERN.matcher(value.replace(" ", "")).matches();
}
'''),
    _t("java-xnone-15", "NONE", r'''
@Async
public CompletableFuture<Void> sendConfirmation(Long orderId, String email) {
    try {
        mailSender.send(templates.orderConfirmation(orderId, email));
        log.info("confirmation sent for order {}", orderId);
    } catch (MailException e) {
        log.error("could not send confirmation for order {}", orderId, e);
        throw e;
    }
    return CompletableFuture.completedFuture(null);
}
'''),
]
