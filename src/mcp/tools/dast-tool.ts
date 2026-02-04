import axios from 'axios';
import Joi from 'joi';
import winston from 'winston';
import { writeFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'fs';
import { join, resolve, basename, dirname } from 'path';
import { spawn } from 'child_process';

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.json(),
  transports: [new winston.transports.Console()]
});

interface DASTParams {
  target_url: string;
  project_path?: string;
  scan_type?: 'quick' | 'baseline' | 'full';
  tool?: 'docker-zap' | 'zap-api' | 'auto';
}

interface DASTVulnerability {
  id: string;
  name: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: string;
  description: string;
  url: string;
  method: string;
  attack: string;
  evidence?: string;
  reference: string;
  solution?: string;
  cwe_id?: number;
}

interface DASTScanResult {
  tool: string;
  scan_id: string;
  status: 'completed' | 'failed' | 'running';
  target_url: string;
  project_path?: string;
  vulnerabilities: DASTVulnerability[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  coverage: {
    urls_found: number;
    urls_tested: number;
  };
  metadata: {
    scan_duration: number;
    scan_type: string;
    timestamp: string;
  };
}

export class DASTTool {
  private readonly validationSchema = Joi.object({
    target_url: Joi.string().uri().required(),
    project_path: Joi.string().optional(),
    scan_type: Joi.string().valid('quick', 'baseline', 'full').default('baseline'),
    tool: Joi.string().valid('docker-zap', 'zap-api', 'auto').default('docker-zap')
  });

  async executeScan(params: DASTParams): Promise<any> {
    const startTime = Date.now();
    
    try {
      const { error, value } = this.validationSchema.validate(params);
      if (error) throw new Error(`Parámetros inválidos: ${error.details[0]?.message}`);

      const validatedParams = value as DASTParams;
      logger.info('Iniciando escaneo DAST real con OWASP ZAP', { target: validatedParams.target_url });

      // Validar que el objetivo sea alcanzable antes de lanzar Docker
      await this.validateTarget(validatedParams.target_url);

      let result: DASTScanResult;

      // Ejecución mediante Docker (Ideal para automatización en CI/CD y proyectos de residencia)
      if (validatedParams.tool === 'docker-zap' || validatedParams.tool === 'auto') {
        result = await this.runZapDockerScan(validatedParams);
      } else {
        throw new Error('El modo de herramienta solicitado no está implementado o requiere ZAP_API_KEY.');
      }

      result.metadata.scan_duration = Date.now() - startTime;
      result.project_path = validatedParams.project_path;
      
      this.saveScanResult(result);
      const reportGen = this.generateMarkdownReport(result);

      return {
        content: [{
          type: 'text',
          text: JSON.stringify({ 
            ...result, 
            report_file: reportGen.filePath,
            success: true 
          }, null, 2)
        }]
      };

    } catch (error) {
      logger.error('Fallo en el escaneo DAST', { error: (error as Error).message });
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({ success: false, error: (error as Error).message }, null, 2)
        }]
      };
    }
  }

  private async validateTarget(targetUrl: string): Promise<void> {
    try {
      await axios.get(targetUrl, { timeout: 5000, validateStatus: () => true });
    } catch (e) {
      throw new Error(`El objetivo ${targetUrl} no es accesible.`);
    }
  }

  private async runZapDockerScan(params: DASTParams): Promise<DASTScanResult> {
    const scanId = `dast-zap-${Date.now()}`;
    const reportName = `${scanId}-report.json`;
    const workDir = process.cwd();

    // Ajuste para Docker: localhost en el host no es localhost en el contenedor
    let targetUrl = params.target_url;
    const isLocalhost = targetUrl.includes('localhost') || targetUrl.includes('127.0.0.1');
    
    if (isLocalhost) {
      // Reemplazar localhost con host.docker.internal para Docker Desktop (Windows/Mac)
      targetUrl = targetUrl.replace(/localhost|127\.0\.0\.1/g, 'host.docker.internal');
      logger.info(`Ajustando objetivo localhost para Docker: ${targetUrl}`);
    }

    // Comando para correr el Baseline Scan oficial de ZAP
    const dockerArgs = [
      'run', '--rm',
      // Asegurar acceso al host (útil para Linux, inocuo en Windows/Mac Docker Desktop recientes)
      '--add-host=host.docker.internal:host-gateway',
      '-v', `${workDir}:/zap/wrk/:rw`,
      'ghcr.io/zaproxy/zaproxy:stable',
      'zap-baseline.py',
      '-t', targetUrl,
      '-J', reportName
    ];

    return new Promise((resolve, reject) => {
      logger.info('Lanzando contenedor Docker de ZAP...', { command: `docker ${dockerArgs.join(' ')}` });
      const zap = spawn('docker', dockerArgs);

      let stderr = '';
      let stdout = '';

      zap.stdout.on('data', (data) => { stdout += data.toString(); });
      zap.stderr.on('data', (data) => { stderr += data.toString(); });

      zap.on('close', (code) => {
        try {
          const reportPath = join(workDir, reportName);
          if (existsSync(reportPath)) {
            const rawData = JSON.parse(readFileSync(reportPath, 'utf-8'));
            resolve(this.parseZapReport(rawData, params, scanId));
          } else {
            const errorDetails = stderr || stdout || 'Sin salida de logs.';
            logger.error('ZAP scan failed', { code, stderr, stdout });
            reject(new Error(`ZAP no generó el reporte esperado. Código de salida: ${code}. Detalles: ${errorDetails}`));
          }
        } catch (e) {
          reject(new Error("Error al leer el reporte de ZAP."));
        }
      });
    });
  }

  private parseZapReport(zapJson: any, params: DASTParams, scanId: string): DASTScanResult {
    const site = zapJson.site[0] || { alerts: [] };
    const alerts = site.alerts || [];

    const vulnerabilities: DASTVulnerability[] = alerts.map((a: any) => ({
      id: `ZAP-${a.pluginid}`,
      name: a.alert,
      severity: this.mapSeverity(a.riskcode),
      confidence: a.confidence,
      description: a.desc,
      url: a.instances[0]?.uri || params.target_url,
      method: a.instances[0]?.method || 'GET',
      attack: a.instances[0]?.evidence || '',
      reference: `https://www.zaproxy.org/docs/alerts/${a.pluginid}/`,
      solution: a.solution,
      cwe_id: parseInt(a.cweid)
    }));

    return {
      tool: 'OWASP ZAP (Docker)',
      scan_id: scanId,
      status: 'completed',
      target_url: params.target_url,
      vulnerabilities,
      summary: this.calculateSummary(vulnerabilities),
      coverage: { urls_found: site.instances?.length || 0, urls_tested: alerts.length },
      metadata: { scan_duration: 0, scan_type: params.scan_type || 'baseline', timestamp: new Date().toISOString() }
    };
  }

  private mapSeverity(code: string): any {
    const map: any = { "3": "high", "2": "medium", "1": "low", "0": "low" };
    return map[code] || "medium";
  }

  private calculateSummary(vulns: DASTVulnerability[]) {
    return {
      total: vulns.length,
      critical: vulns.filter(v => v.severity === 'critical').length,
      high: vulns.filter(v => v.severity === 'high').length,
      medium: vulns.filter(v => v.severity === 'medium').length,
      low: vulns.filter(v => v.severity === 'low').length,
    };
  }

  private saveScanResult(result: DASTScanResult): void {
    const dir = join(process.cwd(), 'scan-results');
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, `${result.scan_id}.json`), JSON.stringify(result, null, 2));
  }

  private generateMarkdownReport(result: DASTScanResult): { filePath: string | null, content: string, error?: string } {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').split('T')[0];
    const fileName = `REPORTE_DAST_${result.scan_id}_${timestamp}.md`;
    
    // Usar project_path como directorio si es posible
    let outputDir = process.cwd();
    
    if (result.project_path) {
      try {
        const resolvedPath = resolve(result.project_path);
        if (existsSync(resolvedPath)) {
          const stats = statSync(resolvedPath);
          if (stats.isDirectory()) {
            outputDir = resolvedPath;
          } else {
            outputDir = dirname(resolvedPath);
          }
        }
      } catch (error) {
        logger.warn('Failed to use project path for report', { path: result.project_path, error });
      }
    }
    
    const filePath = join(outputDir, fileName);
    
    let markdown = `# Reporte de Escaneo de Seguridad DAST\n\n`;
    markdown += `**ID del Escaneo:** ${result.scan_id}\n`;
    markdown += `**Herramienta:** ${result.tool}\n`;
    markdown += `**Objetivo:** ${result.target_url}\n`;
    markdown += `**Fecha:** ${result.metadata.timestamp}\n`;
    markdown += `**Duración:** ${result.metadata.scan_duration}ms\n`;
    markdown += `**Tipo de Escaneo:** ${result.metadata.scan_type}\n\n`;

    // Resumen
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
      const bySeverity: { [key: string]: DASTVulnerability[] } = {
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
            const title = this.translateContent(vuln.name || 'Vulnerabilidad');
            const description = this.translateContent(vuln.description);

            markdown += `#### ${index + 1}. ${title}\n\n`;
            markdown += `**ID:** ${vuln.id}\n\n`;
            markdown += `**Descripción:** ${description}\n\n`;
            markdown += `**URL:** \`${vuln.method} ${vuln.url}\`\n\n`;
            
            if (vuln.attack) {
                markdown += `**Ataque/Evidencia:** \`${vuln.attack}\`\n\n`;
            }

            if (vuln.solution) {
                const solution = this.translateContent(vuln.solution);
                markdown += `**Solución:** ${solution}\n\n`;
            }
            
            if (vuln.reference) {
                markdown += `**Referencia:** ${vuln.reference}\n\n`;
            }
            
            markdown += `---\n\n`;
          });
        }
      });
    } else {
      markdown += `## Vulnerabilidades\n\nNo se detectaron vulnerabilidades en este escaneo.\n\n`;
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
      'Cross Site Scripting': 'Cross-Site Scripting (XSS)',
      'SQL Injection': 'Inyección SQL',
      'Path Traversal': 'Recorrido de Rutas (Path Traversal)',
      'Remote File Inclusion': 'Inclusión Remota de Archivos',
      'Server Side Include': 'Inclusión del Lado del Servidor',
      'Cross-Domain Misconfiguration': 'Mala Configuración de Cross-Domain',
      'Server leaks information': 'El servidor filtra información',
      'X-Content-Type-Options header missing': 'Falta cabecera X-Content-Type-Options',
      'X-Frame-Options header missing': 'Falta cabecera X-Frame-Options',
      'Strict-Transport-Security header missing': 'Falta cabecera Strict-Transport-Security',
      'Cookie No HttpOnly Flag': 'Cookie sin bandera HttpOnly',
      'Cookie Without Secure Flag': 'Cookie sin bandera Secure',
      'Application Error Disclosure': 'Divulgación de Error de Aplicación',
      'Private IP Disclosure': 'Divulgación de IP Privada',
      'Session ID in URL Rewrite': 'ID de Sesión en Reescritura de URL',
      'Content Security Policy (CSP) Header Not Set': 'Cabecera Content Security Policy (CSP) no establecida',
      'Missing Anti-clickjacking Header': 'Falta Cabecera Anti-clickjacking',
      'Timestamp Disclosure': 'Divulgación de Marca de Tiempo',
      'Loosely Scoped Cookie': 'Cookie de Alcance Flexible',
      'Absence of Anti-CSRF Tokens': 'Ausencia de Tokens Anti-CSRF',
      'Directory Browsing': 'Navegación de Directorios',
      'Vulnerable JS Library': 'Librería JS Vulnerable',
      'Ensure that the application/web server sets the Content-Type header appropriately': 'Asegúrese de que la aplicación/servidor web establezca la cabecera Content-Type apropiadamente',
      'Ensure that the web server, application server, load balancer, etc. is configured to suppress "X-Powered-By" headers.': 'Asegúrese de que el servidor web, servidor de aplicaciones, balanceador de carga, etc. esté configurado para suprimir las cabeceras "X-Powered-By".'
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