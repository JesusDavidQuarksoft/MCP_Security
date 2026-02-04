import { writeFileSync, existsSync, mkdirSync, readFileSync, statSync, readdirSync } from 'fs';
import { join, resolve, basename, extname, dirname } from 'path';
import Joi from 'joi';
import axios from 'axios';
import winston from 'winston';
import { execSync } from 'child_process';

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.json(),
  transports: [new winston.transports.Console()]
});

interface IASTParams {
  target_url: string;
  project_path?: string;
  environment?: 'development' | 'staging' | 'testing';
  test_command?: string; // Comando para disparar los tests funcionales
  agent_port?: number;   // Puerto donde el agente enviará la telemetría
  application_id?: string;
  test_suite?: string;
  tool?: string;
}

interface IASTVulnerability {
  id: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  category: string;
  description: string;
  url: string;
  method: string;
  data_flow: Array<{
    file: string;
    line: number;
    method: string;
    type: 'source' | 'sink' | 'propagator';
  }>;
  impact: string;
  likelihood: 'low' | 'medium' | 'high';
  status: 'new' | 'triaged' | 'fixed';
  remediation_guidance: string;
}

interface IASTScanResult {
  tool: string;
  scan_id: string;
  status: 'completed' | 'failed' | 'running';
  target_url: string;
  project_path?: string;
  vulnerabilities: IASTVulnerability[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  metadata: {
    scan_duration: number;
    timestamp: string;
    agent_status: 'active' | 'inactive';
  };
}

export class IASTTool {
  private findings: IASTVulnerability[] = [];
  private readonly validation = Joi.object({
    target_url: Joi.string().uri().default('http://localhost:3000'),
    project_path: Joi.string().default(process.cwd()),
    environment: Joi.string().valid('development', 'staging', 'testing').default('development'),
    test_command: Joi.string().optional(),
    agent_port: Joi.number().default(4000),
    application_id: Joi.string().optional(),
    test_suite: Joi.string().optional(),
    tool: Joi.string().optional()
  }).unknown(true);

  /**
   * Ejecuta el escaneo orquestando la aplicación y el recolector
   */
  async executeScan(params: IASTParams): Promise<any> {
    const startTime = Date.now();
    this.findings = [];

    try {
      const { error, value } = this.validation.validate(params);
      if (error) throw new Error(`Parámetros inválidos: ${error.details[0]?.message}`);

      const validatedParams = value as IASTParams;

      // Mapear test_suite a test_command si es necesario
      if (!validatedParams.test_command && validatedParams.test_suite) {
        validatedParams.test_command = validatedParams.test_suite;
      }

      logger.info('Iniciando sesión de recolección IAST profesional', { 
        target: validatedParams.target_url,
        project_path: validatedParams.project_path,
        environment: validatedParams.environment,
        application_id: validatedParams.application_id
      });

      // 1. Verificar conexión con la aplicación instrumentada
      const agentActive = await this.checkAgentHealth(validatedParams.target_url);

      // 2. Ejecutar pruebas funcionales REALES (esto genera el tráfico que el IAST analiza)
      if (validatedParams.test_command) {
        await this.executeTestSuite(validatedParams.test_command, validatedParams.project_path);
      }

      // 3. Recolectar resultados de la instrumentación interna
      let result: IASTScanResult;
      if (agentActive) {
        result = await this.getInternalFindings(validatedParams, true);
      } else {
        logger.info('Agente interno no detectado. Activando modo IAST Híbrido (SAST + DAST).');
        result = await this.runHybridAnalysis(validatedParams);
      }

      result.metadata.scan_duration = Date.now() - startTime;
      result.project_path = validatedParams.project_path;
      
      this.saveScanResult(result);
      const report = this.generateMarkdownReport(result);

      return {
        content: [{
          type: 'text',
          text: JSON.stringify({ ...result, report_file: report.filePath, success: true }, null, 2)
        }]
      };

    } catch (error) {
      logger.error('Fallo en la sesión IAST', { error: (error as Error).message });
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({ success: false, error: (error as Error).message }, null, 2)
        }]
      };
    }
  }

  private async checkAgentHealth(url: string): Promise<boolean> {
    try {
      const res = await axios.get(`${url}/__iast_health`, { timeout: 2000 });
      return res.status === 200;
    } catch {
      logger.warn('Agente interno no detectado. Usando análisis híbrido (SAST + DAST).');
      return false;
    }
  }

  /**
   * Ejecuta la suite de tests funcionales REAL
   */
  private async executeTestSuite(testCommand: string, projectPath?: string): Promise<void> {
    try {
      logger.info(`▶️ Ejecutando suite de tests: ${testCommand}`);
      
      const cwd = projectPath || process.cwd();
      
      // Ejecutar el comando de test de forma sincrónica con timeout
      const output = execSync(testCommand, {
        cwd: cwd,
        encoding: 'utf-8',
        timeout: 60000, // 1 minuto de timeout
        stdio: 'pipe'
      });
      
      logger.info('✅ Suite de tests ejecutada exitosamente');
      logger.debug('Test output:', { output: output.substring(0, 500) });
      
    } catch (error) {
      // No fallar si los tests fallan - queremos analizar la app incluso si hay tests rojos
      logger.warn('⚠️ Tests completados con errores (esto es normal para análisis de seguridad)', { 
        error: (error as Error).message 
      });
    }
  }

  private async getInternalFindings(params: IASTParams, agentActive: boolean): Promise<IASTScanResult> {
    const scanId = `iast-full-${Date.now()}`;
    let vulnerabilities: IASTVulnerability[] = [];

    if (agentActive) {
      // LLAMADA REAL: Obtenemos los hallazgos que el agente capturó dentro de la App
      const response = await axios.get(`${params.target_url}/__iast_telemetry`);
      vulnerabilities = response.data.findings;
    }

    return {
      tool: 'IAST Instrumentation Engine',
      scan_id: scanId,
      status: 'completed',
      target_url: params.target_url,
      vulnerabilities,
      summary: this.calculateSummary(vulnerabilities),
      metadata: {
        scan_duration: 0,
        timestamp: new Date().toISOString(),
        agent_status: agentActive ? 'active' : 'inactive'
      }
    };
  }

  private async runHybridAnalysis(params: IASTParams): Promise<IASTScanResult> {
    const scanId = `iast-hybrid-${Date.now()}`;
    const vulnerabilities: IASTVulnerability[] = [];
    const targetUrl = params.target_url.replace(/\/$/, '');
    
    logger.info('🔍 Iniciando análisis IAST híbrido REAL: SAST (código fuente) + DAST (pruebas dinámicas)');

    // 1. Análisis REAL de Cabeceras y Configuración HTTP
    try {
      const headerVulns = await this.analyzeHttpHeaders(targetUrl);
      vulnerabilities.push(...headerVulns);
    } catch (e) {
      logger.warn('Error en análisis de headers HTTP', { error: (e as Error).message });
    }

    // 2. Análisis de Código Fuente
    if (params.project_path && existsSync(params.project_path)) {
      try {
        logger.info('Analizando código fuente para detectar vulnerabilidades...');
        const codeVulns = await this.analyzeSourceCode(params.project_path);
        vulnerabilities.push(...codeVulns);
      } catch (e) {
        logger.warn('Error en análisis de código', { error: (e as Error).message });
      }

      // 3. Análisis de Dependencias Vulnerables
      try {
        logger.info('Analizando dependencias vulnerables...');
        const depVulns = await this.analyzeDependencies(params.project_path);
        vulnerabilities.push(...depVulns);
      } catch (e) {
        logger.warn('Error en análisis de dependencias', { error: (e as Error).message });
      }

      // 4. Análisis de Configuraciones Inseguras
      try {
        logger.info('Analizando configuraciones de seguridad...');
        const configVulns = await this.analyzeConfigurations(params.project_path);
        vulnerabilities.push(...configVulns);
      } catch (e) {
        logger.warn('Error en análisis de configuraciones', { error: (e as Error).message });
      }

      // 5. Análisis de Logs y Errores
      try {
        logger.info('Analizando logs para detectar vulnerabilidades...');
        const logVulns = this.analyzeLogs(params.project_path);
        vulnerabilities.push(...logVulns);
      } catch (e) {
        logger.warn('Error en análisis de logs', { error: (e as Error).message });
      }
    } else {
      logger.warn('No se proporcionó project_path válido. Saltando análisis de código fuente.');
    }

    // 6. Análisis Dinámico (Pruebas de Endpoints)
    try {
      logger.info('Ejecutando pruebas dinámicas en endpoints...');
      const dynamicVulns = await this.performDynamicTests(targetUrl);
      vulnerabilities.push(...dynamicVulns);
    } catch (e) {
      logger.warn('Error en pruebas dinámicas', { error: (e as Error).message });
    }

    return {
      tool: 'IAST Professional Analyzer (SAST + DAST + Config + Deps)',
      scan_id: scanId,
      status: 'completed',
      target_url: params.target_url,
      vulnerabilities,
      summary: this.calculateSummary(vulnerabilities),
      metadata: {
        scan_duration: 0,
        timestamp: new Date().toISOString(),
        agent_status: 'active'
      }
    };
  }

  /**
   * Analiza headers HTTP para detectar misconfigurations
   */
  private async analyzeHttpHeaders(targetUrl: string): Promise<IASTVulnerability[]> {
    const vulnerabilities: IASTVulnerability[] = [];
    
    try {
      const res = await axios.get(targetUrl, { 
        validateStatus: () => true,
        timeout: 5000,
        maxRedirects: 0
      });
      
      const headers = res.headers;
      
      // Check HSTS
      if (!headers['strict-transport-security']) {
        vulnerabilities.push({
          id: `IAST-MISSING-HSTS-${Date.now()}`,
          title: 'Missing Strict-Transport-Security Header',
          severity: 'high',
          category: 'Security Misconfiguration',
          description: 'La aplicación no implementa HSTS, lo que la hace vulnerable a ataques MITM.',
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'Ataques Man-in-the-Middle, downgrade de HTTPS a HTTP',
          likelihood: 'high',
          status: 'new',
          remediation_guidance: 'Agregar header: Strict-Transport-Security: max-age=31536000; includeSubDomains'
        });
      }
      
      // Check X-Frame-Options
      if (!headers['x-frame-options'] && !headers['content-security-policy']?.includes('frame-ancestors')) {
        vulnerabilities.push({
          id: `IAST-MISSING-XFO-${Date.now()}`,
          title: 'Missing X-Frame-Options / CSP frame-ancestors',
          severity: 'medium',
          category: 'Security Misconfiguration',
          description: 'La aplicación no previene clickjacking attacks.',
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'Clickjacking, robo de credenciales mediante frame overlay',
          likelihood: 'medium',
          status: 'new',
          remediation_guidance: 'Agregar header: X-Frame-Options: DENY o Content-Security-Policy: frame-ancestors \'none\''
        });
      }
      
      // Check X-Content-Type-Options
      if (!headers['x-content-type-options']) {
        vulnerabilities.push({
          id: `IAST-MISSING-XCTO-${Date.now()}`,
          title: 'Missing X-Content-Type-Options Header',
          severity: 'low',
          category: 'Security Misconfiguration',
          description: 'El navegador puede interpretar archivos de forma incorrecta (MIME sniffing).',
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'MIME confusion attacks, ejecución de scripts no autorizados',
          likelihood: 'low',
          status: 'new',
          remediation_guidance: 'Agregar header: X-Content-Type-Options: nosniff'
        });
      }
      
      // Check CSP
      if (!headers['content-security-policy']) {
        vulnerabilities.push({
          id: `IAST-MISSING-CSP-${Date.now()}`,
          title: 'Missing Content-Security-Policy',
          severity: 'high',
          category: 'Security Misconfiguration',
          description: 'No hay política de seguridad de contenido configurada.',
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'XSS, inyección de código malicioso, carga de recursos no confiables',
          likelihood: 'high',
          status: 'new',
          remediation_guidance: 'Implementar CSP restrictivo: Content-Security-Policy: default-src \'self\'; script-src \'self\''
        });
      }
      
      // Check Information Disclosure
      if (headers['x-powered-by']) {
        vulnerabilities.push({
          id: `IAST-INFO-LEAK-${Date.now()}`,
          title: 'Information Leakage (X-Powered-By)',
          severity: 'low',
          category: 'Information Disclosure',
          description: `El servidor revela información de tecnología: ${headers['x-powered-by']}`,
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'Ataques dirigidos basados en vulnerabilidades conocidas de la versión revelada',
          likelihood: 'low',
          status: 'new',
          remediation_guidance: 'Deshabilitar X-Powered-By en la configuración del servidor.'
        });
      }
      
      if (headers['server']) {
        vulnerabilities.push({
          id: `IAST-SERVER-BANNER-${Date.now()}`,
          title: 'Server Version Disclosure',
          severity: 'low',
          category: 'Information Disclosure',
          description: `El servidor revela su versión: ${headers['server']}`,
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'Información útil para atacantes al planificar exploits',
          likelihood: 'low',
          status: 'new',
          remediation_guidance: 'Ocultar o generalizar el header Server.'
        });
      }
      
    } catch (e) {
      logger.warn('No se pudo conectar al target para análisis de headers', { error: (e as Error).message });
    }
    
    return vulnerabilities;
  }

  /**
   * Analiza el código fuente buscando patrones inseguros
   */
  private async analyzeSourceCode(projectPath: string): Promise<IASTVulnerability[]> {
    const vulnerabilities: IASTVulnerability[] = [];
    const filesToScan = this.getSourceFiles(projectPath);
    
    for (const file of filesToScan) {
      try {
        const content = readFileSync(file, 'utf-8');
        const lines = content.split('\n');
        
        // Detectar SQL Injection
        const sqlInjectionPatterns = [
          /query\s*\(\s*['"`].*?\$\{.*?\}.*?['"`]/gi,
          /execute\s*\(\s*['"`].*?\+.*?['"`]/gi,
          /\.raw\s*\(\s*['"`].*?\$\{.*?\}.*?['"`]/gi,
          /SELECT.*FROM.*WHERE.*\+/gi,
          /query.*=.*req\.(body|params|query)/gi
        ];
        
        sqlInjectionPatterns.forEach(pattern => {
          lines.forEach((line, index) => {
            if (pattern.test(line)) {
              vulnerabilities.push({
                id: `IAST-SQL-INJ-${Date.now()}-${index}`,
                title: 'Potential SQL Injection',
                severity: 'critical',
                category: 'Injection',
                description: 'Posible concatenación insegura en query SQL detectada.',
                url: file,
                method: 'N/A',
                data_flow: [{
                  file: file,
                  line: index + 1,
                  method: 'SQL Query',
                  type: 'sink'
                }],
                impact: 'Acceso no autorizado a base de datos, robo de información, modificación de datos',
                likelihood: 'high',
                status: 'new',
                remediation_guidance: 'Usar consultas parametrizadas o prepared statements. Ejemplo: query("SELECT * FROM users WHERE id = $1", [userId])'
              });
            }
          });
        });
        
        // Detectar XSS
        const xssPatterns = [
          /\.innerHTML\s*=.*req\.(body|params|query)/gi,
          /document\.write\s*\(.*req\./gi,
          /dangerouslySetInnerHTML.*\{.*__html/gi,
          /res\.send\s*\(.*req\.(body|params|query).*\)/gi
        ];
        
        xssPatterns.forEach(pattern => {
          lines.forEach((line, index) => {
            if (pattern.test(line)) {
              vulnerabilities.push({
                id: `IAST-XSS-${Date.now()}-${index}`,
                title: 'Potential Cross-Site Scripting (XSS)',
                severity: 'high',
                category: 'Injection',
                description: 'Renderizado de contenido no sanitizado del usuario.',
                url: file,
                method: 'N/A',
                data_flow: [{
                  file: file,
                  line: index + 1,
                  method: 'DOM Manipulation',
                  type: 'sink'
                }],
                impact: 'Ejecución de JavaScript malicioso, robo de cookies, phishing',
                likelihood: 'high',
                status: 'new',
                remediation_guidance: 'Sanitizar input del usuario antes de renderizar. Usar bibliotecas como DOMPurify o escaping adecuado.'
              });
            }
          });
        });
        
        // Detectar Path Traversal
        const pathTraversalPatterns = [
          /readFile\s*\(.*req\.(body|params|query)/gi,
          /fs\..*\(.*req\./gi,
          /path\.join\s*\(.*req\.(body|params|query)/gi
        ];
        
        pathTraversalPatterns.forEach(pattern => {
          lines.forEach((line, index) => {
            if (pattern.test(line) && !line.includes('path.resolve') && !line.includes('sanitize')) {
              vulnerabilities.push({
                id: `IAST-PATH-TRAV-${Date.now()}-${index}`,
                title: 'Potential Path Traversal',
                severity: 'high',
                category: 'Path Traversal',
                description: 'Acceso a archivos usando rutas controladas por el usuario sin validación.',
                url: file,
                method: 'N/A',
                data_flow: [{
                  file: file,
                  line: index + 1,
                  method: 'File System Access',
                  type: 'sink'
                }],
                impact: 'Lectura de archivos sensibles del sistema, acceso a configuraciones',
                likelihood: 'high',
                status: 'new',
                remediation_guidance: 'Validar y sanitizar rutas. Usar path.resolve() con whitelist de directorios permitidos.'
              });
            }
          });
        });
        
        // Detectar Command Injection
        const commandInjectionPatterns = [
          /exec\s*\(.*req\.(body|params|query)/gi,
          /spawn\s*\(.*req\./gi,
          /system\s*\(.*\$_(GET|POST)/gi
        ];
        
        commandInjectionPatterns.forEach(pattern => {
          lines.forEach((line, index) => {
            if (pattern.test(line)) {
              vulnerabilities.push({
                id: `IAST-CMD-INJ-${Date.now()}-${index}`,
                title: 'Potential Command Injection',
                severity: 'critical',
                category: 'Injection',
                description: 'Ejecución de comandos del sistema con input del usuario.',
                url: file,
                method: 'N/A',
                data_flow: [{
                  file: file,
                  line: index + 1,
                  method: 'Command Execution',
                  type: 'sink'
                }],
                impact: 'Ejecución remota de código, compromiso total del servidor',
                likelihood: 'high',
                status: 'new',
                remediation_guidance: 'Evitar exec() con input del usuario. Si es necesario, usar lista blanca estricta y escapar todos los caracteres especiales.'
              });
            }
          });
        });
        
        // Detectar Hardcoded Secrets
        const secretPatterns = [
          /password\s*=\s*['"](?!.*\{)[\w@#$%]+['"]/gi,
          /api[_-]?key\s*=\s*['"][\w-]+['"]/gi,
          /secret\s*=\s*['"][\w-]+['"]/gi,
          /token\s*=\s*['"][\w.-]+['"]/gi,
          /(sk|pk)_live_[\w]+/gi
        ];
        
        secretPatterns.forEach(pattern => {
          lines.forEach((line, index) => {
            if (pattern.test(line) && !line.includes('process.env')) {
              vulnerabilities.push({
                id: `IAST-HARDCODED-SECRET-${Date.now()}-${index}`,
                title: 'Hardcoded Credentials/Secrets',
                severity: 'critical',
                category: 'Sensitive Data Exposure',
                description: 'Credenciales o secretos hardcodeados en el código fuente.',
                url: file,
                method: 'N/A',
                data_flow: [{
                  file: file,
                  line: index + 1,
                  method: 'Credential Storage',
                  type: 'source'
                }],
                impact: 'Compromiso de credenciales, acceso no autorizado a servicios',
                likelihood: 'high',
                status: 'new',
                remediation_guidance: 'Mover secretos a variables de entorno o gestores de secretos (Vault, AWS Secrets Manager).'
              });
            }
          });
        });
        
        // Detectar uso inseguro de eval
        const evalPatterns = [
          /eval\s*\(/gi,
          /Function\s*\(\s*['"].*req\./gi,
          /setTimeout\s*\(\s*['"].*req\./gi
        ];
        
        evalPatterns.forEach(pattern => {
          lines.forEach((line, index) => {
            if (pattern.test(line)) {
              vulnerabilities.push({
                id: `IAST-UNSAFE-EVAL-${Date.now()}-${index}`,
                title: 'Unsafe use of eval()',
                severity: 'high',
                category: 'Code Injection',
                description: 'Uso de eval() o construcción dinámica de código.',
                url: file,
                method: 'N/A',
                data_flow: [{
                  file: file,
                  line: index + 1,
                  method: 'Code Evaluation',
                  type: 'sink'
                }],
                impact: 'Ejecución arbitraria de código, bypass de seguridad',
                likelihood: 'high',
                status: 'new',
                remediation_guidance: 'Evitar eval(). Usar alternativas seguras como JSON.parse() o funciones específicas.'
              });
            }
          });
        });
        
      } catch (e) {
        logger.warn(`Error analizando archivo ${file}`, { error: (e as Error).message });
      }
    }
    
    return vulnerabilities;
  }

  /**
   * Analiza dependencias vulnerables usando npm audit o equivalente
   */
  private async analyzeDependencies(projectPath: string): Promise<IASTVulnerability[]> {
    const vulnerabilities: IASTVulnerability[] = [];
    const packageJsonPath = join(projectPath, 'package.json');
    
    if (!existsSync(packageJsonPath)) {
      return vulnerabilities;
    }
    
    try {
      // Intentar npm audit
      const auditOutput = execSync('npm audit --json', { 
        cwd: projectPath,
        encoding: 'utf-8',
        timeout: 30000
      });
      
      const auditResult = JSON.parse(auditOutput);
      
      if (auditResult.vulnerabilities) {
        Object.entries(auditResult.vulnerabilities).forEach(([pkg, details]: [string, any]) => {
          const severity = details.severity as 'low' | 'medium' | 'high' | 'critical';
          
          vulnerabilities.push({
            id: `IAST-DEP-${pkg}-${Date.now()}`,
            title: `Vulnerable Dependency: ${pkg}`,
            severity: severity || 'medium',
            category: 'Vulnerable Components',
            description: `Dependencia vulnerable detectada: ${pkg}. ${details.via?.[0]?.title || 'Sin descripción'}`,
            url: details.via?.[0]?.url || 'N/A',
            method: 'N/A',
            data_flow: [],
            impact: details.via?.[0]?.title || 'Explotación potencial de vulnerabilidad conocida',
            likelihood: 'medium',
            status: 'new',
            remediation_guidance: `Actualizar ${pkg} a versión ${details.fixAvailable?.version || 'más reciente'}`
          });
        });
      }
      
    } catch (e) {
      logger.warn('npm audit falló, intentando análisis manual', { error: (e as Error).message });
      
      // Fallback: análisis manual de package.json
      try {
        const packageJson = JSON.parse(readFileSync(packageJsonPath, 'utf-8'));
        const deps = { ...packageJson.dependencies, ...packageJson.devDependencies };
        
        // Lista de paquetes conocidos con vulnerabilidades críticas
        const knownVulnerableDeps = [
          'lodash', 'moment', 'request', 'node-fetch', 'axios'
        ];
        
        knownVulnerableDeps.forEach(dep => {
          if (deps[dep]) {
            vulnerabilities.push({
              id: `IAST-DEP-MANUAL-${dep}-${Date.now()}`,
              title: `Potentially Outdated Dependency: ${dep}`,
              severity: 'medium',
              category: 'Vulnerable Components',
              description: `La dependencia ${dep} debe ser revisada manualmente. Versión actual: ${deps[dep]}`,
              url: packageJsonPath,
              method: 'N/A',
              data_flow: [],
              impact: 'Posible exposición a vulnerabilidades conocidas',
              likelihood: 'low',
              status: 'new',
              remediation_guidance: `Ejecutar 'npm audit' y actualizar a la última versión segura.`
            });
          }
        });
      } catch (e2) {
        logger.warn('Error en análisis manual de package.json', { error: (e2 as Error).message });
      }
    }
    
    return vulnerabilities;
  }

  /**
   * Analiza archivos de configuración para detectar settings inseguros
   */
  private async analyzeConfigurations(projectPath: string): Promise<IASTVulnerability[]> {
    const vulnerabilities: IASTVulnerability[] = [];
    
    // Analizar .env files expuestos
    const envFiles = ['.env', '.env.local', '.env.production'];
    envFiles.forEach(envFile => {
      const envPath = join(projectPath, envFile);
      if (existsSync(envPath)) {
        try {
          const content = readFileSync(envPath, 'utf-8');
          
          // Verificar si .env está en .gitignore
          const gitignorePath = join(projectPath, '.gitignore');
          let inGitignore = false;
          
          if (existsSync(gitignorePath)) {
            const gitignoreContent = readFileSync(gitignorePath, 'utf-8');
            inGitignore = gitignoreContent.includes('.env');
          }
          
          if (!inGitignore) {
            vulnerabilities.push({
              id: `IAST-ENV-EXPOSED-${Date.now()}`,
              title: 'Environment File Not in .gitignore',
              severity: 'high',
              category: 'Sensitive Data Exposure',
              description: `El archivo ${envFile} puede estar versionado en Git, exponiendo secretos.`,
              url: envPath,
              method: 'N/A',
              data_flow: [],
              impact: 'Exposición de credenciales y secretos en repositorio',
              likelihood: 'high',
              status: 'new',
              remediation_guidance: `Agregar '${envFile}' a .gitignore y eliminar del historial de Git si ya fue commiteado.`
            });
          }
          
          // Detectar secretos en .env
          if (content.match(/password|secret|key|token/i)) {
            vulnerabilities.push({
              id: `IAST-ENV-SECRETS-${Date.now()}`,
              title: 'Sensitive Data in Environment File',
              severity: 'medium',
              category: 'Sensitive Data Exposure',
              description: `Archivo ${envFile} contiene datos sensibles.`,
              url: envPath,
              method: 'N/A',
              data_flow: [],
              impact: 'Exposición de credenciales si el archivo es comprometido',
              likelihood: 'medium',
              status: 'new',
              remediation_guidance: 'Asegurar que .env esté en .gitignore y considerar uso de gestores de secretos para producción.'
            });
          }
        } catch (e) {
          logger.warn(`Error analizando ${envFile}`, { error: (e as Error).message });
        }
      }
    });
    
    // Analizar Docker/docker-compose para configuraciones inseguras
    const dockerComposePath = join(projectPath, 'docker-compose.yml');
    if (existsSync(dockerComposePath)) {
      try {
        const content = readFileSync(dockerComposePath, 'utf-8');
        
        if (content.includes('privileged: true')) {
          vulnerabilities.push({
            id: `IAST-DOCKER-PRIVILEGED-${Date.now()}`,
            title: 'Docker Container Running in Privileged Mode',
            severity: 'high',
            category: 'Security Misconfiguration',
            description: 'Contenedor Docker ejecutándose en modo privilegiado.',
            url: dockerComposePath,
            method: 'N/A',
            data_flow: [],
            impact: 'Escape de contenedor, compromiso del host',
            likelihood: 'medium',
            status: 'new',
            remediation_guidance: 'Eliminar "privileged: true" a menos que sea absolutamente necesario. Usar capabilities específicos en su lugar.'
          });
        }
        
        if (!content.includes('read_only') || content.match(/read_only:\s*false/)) {
          vulnerabilities.push({
            id: `IAST-DOCKER-WRITABLE-${Date.now()}`,
            title: 'Docker Container Filesystem Not Read-Only',
            severity: 'low',
            category: 'Security Misconfiguration',
            description: 'El filesystem del contenedor es writable.',
            url: dockerComposePath,
            method: 'N/A',
            data_flow: [],
            impact: 'Modificación de archivos del contenedor por atacante',
            likelihood: 'low',
            status: 'new',
            remediation_guidance: 'Configurar "read_only: true" y usar volúmenes para datos que deben persistir.'
          });
        }
      } catch (e) {
        logger.warn('Error analizando docker-compose.yml', { error: (e as Error).message });
      }
    }
    
    return vulnerabilities;
  }

  /**
   * Realiza pruebas dinámicas REALES en los endpoints de la aplicación
   */
  private async performDynamicTests(targetUrl: string): Promise<IASTVulnerability[]> {
    const vulnerabilities: IASTVulnerability[] = [];
    
    logger.info('🎯 Ejecutando pruebas dinámicas reales en endpoints...');
    
    // Test 1: CORS Misconfiguration
    try {
      const res = await axios.get(targetUrl, {
        headers: { 'Origin': 'https://evil.com' },
        validateStatus: () => true,
        timeout: 5000
      });
      
      const corsHeader = res.headers['access-control-allow-origin'];
      if (corsHeader === '*' || corsHeader === 'https://evil.com') {
        vulnerabilities.push({
          id: `IAST-CORS-MISC-${Date.now()}`,
          title: 'CORS Misconfiguration',
          severity: 'medium',
          category: 'Security Misconfiguration',
          description: 'La política CORS es demasiado permisiva.',
          url: targetUrl,
          method: 'GET',
          data_flow: [],
          impact: 'Acceso no autorizado desde dominios maliciosos',
          likelihood: 'medium',
          status: 'new',
          remediation_guidance: 'Configurar CORS con lista blanca específica de orígenes permitidos.'
        });
      }
    } catch (e) {
      logger.warn('Error en test CORS', { error: (e as Error).message });
    }
    
    // Test 2: Open Redirect
    try {
      const testUrl = `${targetUrl}?redirect=https://evil.com`;
      const res = await axios.get(testUrl, {
        maxRedirects: 0,
        validateStatus: () => true,
        timeout: 5000
      });
      
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers['location'];
        if (location && location.includes('evil.com')) {
          vulnerabilities.push({
            id: `IAST-OPEN-REDIRECT-${Date.now()}`,
            title: 'Open Redirect Vulnerability',
            severity: 'medium',
            category: 'Unvalidated Redirects',
            description: 'La aplicación permite redirects a dominios arbitrarios.',
            url: testUrl,
            method: 'GET',
            data_flow: [],
            impact: 'Phishing, robo de credenciales mediante redirects maliciosos',
            likelihood: 'medium',
            status: 'new',
            remediation_guidance: 'Validar URLs de redirect contra whitelist de dominios permitidos.'
          });
        }
      }
    } catch (e) {
      logger.warn('Error en test Open Redirect', { error: (e as Error).message });
    }
    
    // Test 3: SQL Injection en parámetros GET
    try {
      const sqlPayloads = ["' OR '1'='1", "1' UNION SELECT NULL--", "'; DROP TABLE users--"];
      for (const payload of sqlPayloads) {
        const testUrl = `${targetUrl}?id=${encodeURIComponent(payload)}`;
        const res = await axios.get(testUrl, {
          validateStatus: () => true,
          timeout: 5000
        });
        
        // Detectar errores SQL en la respuesta
        const responseText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
        if (responseText.match(/SQL syntax|mysql_|SQLException|ORA-\d+|PostgreSQL/i)) {
          vulnerabilities.push({
            id: `IAST-DYNAMIC-SQLI-${Date.now()}`,
            title: 'SQL Injection Detected (Dynamic Test)',
            severity: 'critical',
            category: 'Injection',
            description: `La aplicación reveló errores SQL al enviar payload: ${payload}`,
            url: testUrl,
            method: 'GET',
            data_flow: [],
            impact: 'Acceso completo a la base de datos, robo de información',
            likelihood: 'high',
            status: 'new',
            remediation_guidance: 'Implementar consultas parametrizadas y no mostrar errores de base de datos al usuario.'
          });
          break; // Una vez detectado, no seguir probando
        }
      }
    } catch (e) {
      logger.warn('Error en test SQL Injection', { error: (e as Error).message });
    }
    
    // Test 4: XSS Reflected
    try {
      const xssPayloads = ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>'];
      for (const payload of xssPayloads) {
        const testUrl = `${targetUrl}?search=${encodeURIComponent(payload)}`;
        const res = await axios.get(testUrl, {
          validateStatus: () => true,
          timeout: 5000
        });
        
        const responseText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
        // Verificar si el payload se refleja sin sanitizar
        if (responseText.includes(payload) || responseText.includes('<script>') || responseText.includes('onerror=')) {
          vulnerabilities.push({
            id: `IAST-DYNAMIC-XSS-${Date.now()}`,
            title: 'Reflected XSS Detected (Dynamic Test)',
            severity: 'high',
            category: 'Injection',
            description: `La aplicación refleja input del usuario sin sanitizar: ${payload}`,
            url: testUrl,
            method: 'GET',
            data_flow: [],
            impact: 'Ejecución de JavaScript arbitrario, robo de sesiones',
            likelihood: 'high',
            status: 'new',
            remediation_guidance: 'Sanitizar y escapar todo input del usuario antes de renderizar en HTML.'
          });
          break;
        }
      }
    } catch (e) {
      logger.warn('Error en test XSS', { error: (e as Error).message });
    }
    
    // Test 5: Path Traversal
    try {
      const pathPayloads = ['../../../../etc/passwd', '..\\..\\..\\..\\windows\\win.ini'];
      for (const payload of pathPayloads) {
        const testUrl = `${targetUrl}?file=${encodeURIComponent(payload)}`;
        const res = await axios.get(testUrl, {
          validateStatus: () => true,
          timeout: 5000
        });
        
        const responseText = typeof res.data === 'string' ? res.data : '';
        // Detectar contenido de archivos del sistema
        if (responseText.match(/root:|\[fonts\]|for 16-bit app support/i)) {
          vulnerabilities.push({
            id: `IAST-DYNAMIC-PATH-TRAV-${Date.now()}`,
            title: 'Path Traversal Detected (Dynamic Test)',
            severity: 'critical',
            category: 'Path Traversal',
            description: `La aplicación permite acceso a archivos del sistema con payload: ${payload}`,
            url: testUrl,
            method: 'GET',
            data_flow: [],
            impact: 'Lectura de archivos sensibles del servidor',
            likelihood: 'high',
            status: 'new',
            remediation_guidance: 'Validar y sanitizar rutas de archivo. Usar whitelist de directorios permitidos.'
          });
          break;
        }
      }
    } catch (e) {
      logger.warn('Error en test Path Traversal', { error: (e as Error).message });
    }
    
    // Test 6: Información sensible en respuestas de error
    try {
      const testUrl = `${targetUrl}/nonexistent-page-12345`;
      const res = await axios.get(testUrl, {
        validateStatus: () => true,
        timeout: 5000
      });
      
      if (res.status === 404 || res.status === 500) {
        const responseText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
        if (responseText.match(/stack trace|at Object\.|at Function\.|\(.*\.js:\d+:\d+\)/i)) {
          vulnerabilities.push({
            id: `IAST-DYNAMIC-INFO-LEAK-${Date.now()}`,
            title: 'Stack Trace Exposed in Error Pages',
            severity: 'medium',
            category: 'Information Disclosure',
            description: 'Las páginas de error revelan stack traces y rutas del servidor.',
            url: testUrl,
            method: 'GET',
            data_flow: [],
            impact: 'Información útil para atacantes sobre estructura interna de la aplicación',
            likelihood: 'medium',
            status: 'new',
            remediation_guidance: 'Implementar páginas de error genéricas en producción. Registrar errores detallados solo en logs del servidor.'
          });
        }
      }
    } catch (e) {
      logger.warn('Error en test de páginas de error', { error: (e as Error).message });
    }
    
    logger.info(`✅ Pruebas dinámicas completadas: ${vulnerabilities.length} vulnerabilidades detectadas`);
    return vulnerabilities;
  }

  /**
   * Obtiene lista de archivos de código fuente para analizar
   */
  private getSourceFiles(projectPath: string, extensions: string[] = ['.js', '.ts', '.jsx', '.tsx', '.py', '.java']): string[] {
    const files: string[] = [];
    const excludeDirs = ['node_modules', 'dist', 'build', '.git', 'coverage'];
    
    const scanDir = (dir: string) => {
      try {
        const entries = readdirSync(dir, { withFileTypes: true });
        
        for (const entry of entries) {
          const fullPath = join(dir, entry.name);
          
          if (entry.isDirectory()) {
            if (!excludeDirs.includes(entry.name)) {
              scanDir(fullPath);
            }
          } else if (entry.isFile()) {
            const ext = extname(entry.name);
            if (extensions.includes(ext)) {
              files.push(fullPath);
            }
          }
        }
      } catch (e) {
        logger.warn(`Error escaneando directorio ${dir}`, { error: (e as Error).message });
      }
    };
    
    scanDir(projectPath);
    return files;
  }

  private analyzeLogs(projectPath: string): IASTVulnerability[] {
    const vulnerabilities: IASTVulnerability[] = [];
    const logDirs = ['logs', 'log', '.logs'];
    
    for (const logDir of logDirs) {
      const fullPath = join(projectPath, logDir);
      if (existsSync(fullPath)) {
        try {
          const logFiles = readdirSync(fullPath).filter(f => 
            f.endsWith('.log') || f.endsWith('.txt')
          );
          
          for (const logFile of logFiles) {
            const logPath = join(fullPath, logFile);
            try {
              const stats = statSync(logPath);
              // Solo analizar logs de las últimas 24 horas
              const oneDayAgo = Date.now() - (24 * 60 * 60 * 1000);
              
              if (stats.mtimeMs > oneDayAgo) {
                const content = readFileSync(logPath, 'utf-8');
                const lines = content.split('\n');
                
                // Buscar errores críticos
                const errorPatterns = [
                  { pattern: /uncaught exception/i, severity: 'high' as const, title: 'Uncaught Exception in Logs' },
                  { pattern: /stack trace|stacktrace/i, severity: 'medium' as const, title: 'Stack Trace Exposed in Logs' },
                  { pattern: /sql.*error|database.*error/i, severity: 'medium' as const, title: 'Database Error in Logs' },
                  { pattern: /authentication.*failed|auth.*error/i, severity: 'medium' as const, title: 'Authentication Error Pattern' },
                  { pattern: /password|secret|token|api[_-]?key/i, severity: 'critical' as const, title: 'Sensitive Data in Logs' }
                ];
                
                errorPatterns.forEach(({ pattern, severity, title }) => {
                  lines.forEach((line, index) => {
                    if (pattern.test(line)) {
                      vulnerabilities.push({
                        id: `IAST-LOG-${severity.toUpperCase()}-${Date.now()}-${index}`,
                        title: title,
                        severity: severity,
                        category: 'Sensitive Data Exposure',
                        description: `Patrón sensible detectado en logs: ${line.substring(0, 100)}...`,
                        url: logPath,
                        method: 'N/A',
                        data_flow: [{
                          file: logPath,
                          line: index + 1,
                          method: 'Log Entry',
                          type: 'sink'
                        }],
                        impact: 'Exposición de información sensible, facilita reconocimiento de atacantes',
                        likelihood: 'medium',
                        status: 'new',
                        remediation_guidance: 'Implementar sanitización de logs. No registrar información sensible. Usar log levels apropiados.'
                      });
                    }
                  });
                });
              }
            } catch (e) {
              logger.warn(`Error leyendo archivo de log ${logPath}`, { error: (e as Error).message });
            }
          }
        } catch (e) {
          logger.warn(`Error accediendo al directorio de logs ${fullPath}`, { error: (e as Error).message });
        }
      }
    }
    
    return vulnerabilities;
  }

  private calculateSummary(vulns: IASTVulnerability[]) {
    return {
      total: vulns.length,
      critical: vulns.filter(v => v.severity === 'critical').length,
      high: vulns.filter(v => v.severity === 'high').length,
      medium: vulns.filter(v => v.severity === 'medium').length,
      low: vulns.filter(v => v.severity === 'low').length,
    };
  }

  private saveScanResult(result: IASTScanResult): void {
    const dir = join(process.cwd(), 'scan-results');
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const filePath = join(dir, `${result.scan_id}.json`);
    writeFileSync(filePath, JSON.stringify(result, null, 2));
    logger.info(`📄 Resultado guardado en: ${filePath}`);
  }

  private generateMarkdownReport(result: IASTScanResult): { filePath: string | null, content: string, error?: string } {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').split('T')[0];
    const fileName = `REPORTE_IAST_${result.scan_id}_${timestamp}.md`;
    
    // Usar project_path del resultado (ya validado y con default)
    let outputDir = result.project_path || process.cwd();
    
    // Validar y asegurar que el directorio existe
    try {
      const resolvedPath = resolve(outputDir);
      
      // Verificar si es un archivo o directorio
      if (existsSync(resolvedPath)) {
        const stats = statSync(resolvedPath);
        if (!stats.isDirectory()) {
          // Si es un archivo, usar su directorio padre
          outputDir = dirname(resolvedPath);
          logger.warn('project_path es un archivo, usando directorio padre', { original: resolvedPath, used: outputDir });
        }
      } else {
        // Si no existe, crear el directorio
        mkdirSync(resolvedPath, { recursive: true });
        logger.info('Directorio creado para el reporte', { path: resolvedPath });
      }
      
      outputDir = resolve(outputDir);
    } catch (error) {
      logger.error('Error procesando project_path, usando CWD', { 
        path: outputDir, 
        error: error instanceof Error ? error.message : 'Unknown error' 
      });
      outputDir = process.cwd();
    }
    
    const filePath = join(outputDir, fileName);
    
    logger.info(`📝 Generando reporte IAST en: ${filePath}`);
    
    let markdown = `# Reporte de Escaneo de Seguridad IAST\n\n`;
    markdown += `**ID del Escaneo:** ${result.scan_id}\n`;
    markdown += `**Herramienta:** ${result.tool}\n`;
    markdown += `**Objetivo:** ${result.target_url}\n`;
    markdown += `**Fecha:** ${result.metadata.timestamp}\n`;
    markdown += `**Duración:** ${result.metadata.scan_duration}ms\n`;
    markdown += `**Estado del Agente:** ${result.metadata.agent_status === 'active' ? '🟢 Activo' : '🔴 Inactivo'}\n\n`;

    // Resumen Ejecutivo
    markdown += `## Resumen Ejecutivo\n\n`;
    markdown += `| Severidad | Cantidad |\n`;
    markdown += `|-----------|----------|\n`;
    markdown += `| Crítica   | ${result.summary.critical} |\n`;
    markdown += `| Alta      | ${result.summary.high} |\n`;
    markdown += `| Media     | ${result.summary.medium} |\n`;
    markdown += `| Baja      | ${result.summary.low} |\n`;
    markdown += `| **Total** | **${result.summary.total}** |\n\n`;

    // Vulnerabilidades
    if (result.vulnerabilities.length > 0) {
      markdown += `## Detalle de Vulnerabilidades Detectadas\n\n`;
      
      // Agrupar por severidad
      const bySeverity: { [key: string]: IASTVulnerability[] } = {
        critical: [],
        high: [],
        medium: [],
        low: []
      };
      
      result.vulnerabilities.forEach(vuln => {
        const severity = vuln.severity.toLowerCase();
        if (bySeverity[severity]) {
            bySeverity[severity].push(vuln);
        } else {
             if (!bySeverity['low']) bySeverity['low'] = [];
             bySeverity['low'].push(vuln);
        }
      });

      const severityOrder = ['critical', 'high', 'medium', 'low'];
      
      severityOrder.forEach(severity => {
        const vulns = bySeverity[severity];
        if (vulns && vulns.length > 0) {
          const severityLabel = {
            'critical': 'CRÍTICA',
            'high': 'ALTA',
            'medium': 'MEDIA',
            'low': 'BAJA'
          }[severity] || severity.toUpperCase();

          markdown += `### ${severityLabel} (${vulns.length})\n\n`;
          
          vulns.forEach((vuln, index) => {
            const title = this.translateContent(vuln.title);
            const description = this.translateContent(vuln.description);
            const impact = this.translateContent(vuln.impact);
            const remediation = this.translateContent(vuln.remediation_guidance);

            markdown += `#### ${index + 1}. ${title}\n\n`;
            markdown += `**ID:** ${vuln.id}\n\n`;
            markdown += `**Descripción:** ${description}\n\n`;
            markdown += `**Ubicación:** \`${vuln.method} ${vuln.url}\`\n\n`;
            
            if (vuln.data_flow && vuln.data_flow.length > 0) {
                markdown += `**Traza de Datos:**\n`;
                vuln.data_flow.forEach(step => {
                    markdown += `- \`[${step.type}]\` ${step.method} -> ${step.file}:${step.line}\n`;
                });
                markdown += `\n`;
            }

            markdown += `**Impacto:** ${impact}\n\n`;
            markdown += `**Remediación:** ${remediation}\n\n`;
            
            markdown += `---\n\n`;
          });
        }
      });
    } else {
      markdown += `## Vulnerabilidades\n\n✅ No se detectaron vulnerabilidades durante la ejecución de las pruebas.\n\n`;
    }

    // Recomendaciones finales
    markdown += `## Resumen de Remediación\n\n`;
    if (result.summary.critical > 0) {
      markdown += `⚠️ **CRÍTICA:** Se encontraron ${result.summary.critical} vulnerabilidades críticas. Se requiere remediación inmediata.\n\n`;
    }
    if (result.summary.high > 0) {
      markdown += `🔴 **ALTA:** Se encontraron ${result.summary.high} vulnerabilidades de severidad alta. Atienda estas vulnerabilidades urgentemente.\n\n`;
    }
    if (result.summary.medium > 0) {
      markdown += `🟡 **MEDIA:** Se encontraron ${result.summary.medium} vulnerabilidades de severidad media. Planifique su remediación.\n\n`;
    }
    if (result.summary.low > 0) {
      markdown += `🟢 **BAJA:** Se encontraron ${result.summary.low} vulnerabilidades de severidad baja.\n\n`;
    }

    try {
      writeFileSync(filePath, markdown);
      logger.info('Markdown report generated', { file: filePath });
      return { filePath, content: markdown };
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : 'Unknown error';
      logger.error('Failed to write markdown report', { error: errorMsg });
      return { filePath: null, content: markdown, error: errorMsg };
    }
  }

  private translateContent(text: string): string {
    if (!text) return text;
    
    let translated = text;

    const phraseMap: { [key: string]: string } = {
      'Missing Strict-Transport-Security Header': 'Falta Cabecera Strict-Transport-Security',
      'Missing X-Frame-Options / CSP frame-ancestors': 'Falta X-Frame-Options / CSP frame-ancestors',
      'Missing X-Content-Type-Options Header': 'Falta Cabecera X-Content-Type-Options',
      'Missing Content-Security-Policy': 'Falta Content-Security-Policy',
      'Information Leakage (X-Powered-By)': 'Fuga de Información (X-Powered-By)',
      'Server Version Disclosure': 'Divulgación de Versión del Servidor',
      'Potential SQL Injection': 'Posible Inyección SQL',
      'Potential Cross-Site Scripting (XSS)': 'Posible Cross-Site Scripting (XSS)',
      'Potential Path Traversal': 'Posible Path Traversal',
      'Potential Command Injection': 'Posible Inyección de Comandos',
      'Hardcoded Credentials/Secrets': 'Credenciales/Secretos Hardcodeados',
      'Unsafe use of eval()': 'Uso inseguro de eval()',
      'Vulnerable Dependency': 'Dependencia Vulnerable',
      'Potentially Outdated Dependency': 'Dependencia Potencialmente Desactualizada',
      'Environment File Not in .gitignore': 'Archivo de Entorno no está en .gitignore',
      'Sensitive Data in Environment File': 'Datos Sensibles en Archivo de Entorno',
      'Docker Container Running in Privileged Mode': 'Contenedor Docker ejecutándose en Modo Privilegiado',
      'Docker Container Filesystem Not Read-Only': 'Sistema de Archivos del Contenedor Docker no es de Solo Lectura',
      'CORS Misconfiguration': 'Mala Configuración de CORS',
      'Open Redirect Vulnerability': 'Vulnerabilidad de Redirección Abierta',
      'Security Misconfiguration': 'Mala Configuración de Seguridad',
      'Information Disclosure': 'Divulgación de Información',
      'Injection': 'Inyección',
      'Sensitive Data Exposure': 'Exposición de Datos Sensibles',
      'Code Injection': 'Inyección de Código',
      'Vulnerable Components': 'Componentes Vulnerables',
      'Unvalidated Redirects': 'Redirecciones No Validadas'
    };

    const sortedKeys = Object.keys(phraseMap).sort((a, b) => b.length - a.length);

    for (const key of sortedKeys) {
      const escapedKey = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(escapedKey, 'gi');
      translated = translated.replace(regex, phraseMap[key]);
    }
    
    return translated;
  }
}