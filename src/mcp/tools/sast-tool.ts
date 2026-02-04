import { spawn } from 'child_process';
import { promises as fs, writeFileSync, existsSync, mkdirSync, statSync } from 'fs';
import path, { join } from 'path';
import Joi from 'joi';
import winston from 'winston';

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.json(),
  transports: [new winston.transports.Console()]
});

interface SASTParams {
  target: string;
  rules?: string[];
  severity_threshold?: 'low' | 'medium' | 'high' | 'critical';
  tool?: 'semgrep' | 'auto';
}

interface Vulnerability {
  id: string;
  severity: string;
  type: string;
  description: string;
  file: string;
  line: number;
  remediation?: string;
}

interface ScanResult {
  tool: string;
  scan_id: string;
  status: 'completed' | 'failed' | 'running';
  vulnerabilities: Vulnerability[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  metadata: {
    scan_duration: number;
    target: string;
    timestamp: string;
  };
}

export class SASTTool {
  private readonly validationSchema = Joi.object({
    target: Joi.string().required(),
    rules: Joi.array().items(Joi.string()).optional(),
    severity_threshold: Joi.string().valid('low', 'medium', 'high', 'critical').optional(),
    tool: Joi.string().valid('semgrep', 'auto').optional()
  });

  async executeScan(params: SASTParams): Promise<any> {
    const startTime = Date.now();
    
    try {
      const { error, value } = this.validationSchema.validate(params);
      if (error) {
        throw new Error(`Invalid parameters: ${error.details[0]?.message}`);
      }

      const validatedParams = value as SASTParams;
      logger.info('Starting SAST scan', { target: validatedParams.target });

      await this.validateTarget(validatedParams.target);

      // Always use semgrep
      const result = await this.runSemgrepScan(validatedParams);

      result.metadata.scan_duration = Date.now() - startTime;
      
      this.saveScanResult(result);

      const filteredResult = this.filterBySeverity(result, validatedParams.severity_threshold);
      
      logger.info('SAST scan completed', {
        scan_id: result.scan_id,
        total_vulnerabilities: filteredResult.summary.total,
        duration: result.metadata.scan_duration
      });

      // Generar reporte en Markdown
      const reportGen = this.generateMarkdownReport(filteredResult);

      return {
        content: [{
          type: 'text',
          text: JSON.stringify({
            ...filteredResult,
            report_file: reportGen.filePath,
            report_saved: !!reportGen.filePath,
            report_error: reportGen.error,
            success: true
          }, null, 2)
        }]
      };

    } catch (error) {
      logger.error('SAST scan failed', { 
        error: error instanceof Error ? error.message : 'Unknown error',
        target: params.target 
      });
      
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({
            success: false,
            error: 'SAST scan failed',
            message: error instanceof Error ? error.message : 'Unknown error',
            code: 'SAST_SCAN_ERROR'
          }, null, 2)
        }]
      };
    }
  }

  private async validateTarget(target: string): Promise<void> {
    try {
      if (target.startsWith('http')) {
        return;
      }

      const resolvedPath = path.resolve(target);
      const stats = await fs.stat(resolvedPath);
      
      if (!stats.isDirectory() && !stats.isFile()) {
        throw new Error('Target must be a valid file or directory');
      }
    } catch (error) {
      throw new Error(`Invalid target: ${target}`);
    }
  }

  private async runSemgrepScan(params: SASTParams): Promise<ScanResult> {
    const scanId = `sast-semgrep-${Date.now()}`;
    
    return new Promise((resolve, reject) => {
      const semgrepArgs = [
        '--json',
        '--no-git-ignore'
      ];

      // Add config - either custom rules or auto
      if (params.rules && params.rules.length > 0) {
        // Add each rule as a separate --config argument
        params.rules.forEach(rule => {
          semgrepArgs.push('--config', rule);
        });
      } else {
        // Use auto config for automatic rule detection
        semgrepArgs.push('--config', 'auto');
      }
      
      // Add target path at the end
      semgrepArgs.push(params.target);

      // Configure environment for UTF-8 encoding on Windows
      const env = {
        ...process.env,
        PYTHONIOENCODING: 'utf-8',
        PYTHONUTF8: '1',
        LC_ALL: 'en_US.UTF-8',
        LANG: 'en_US.UTF-8'
      };

      const semgrep = spawn('semgrep', semgrepArgs, { env });
      let output = '';
      let errorOutput = '';

      semgrep.stdout.on('data', (data) => {
        output += data.toString();
      });

      semgrep.stderr.on('data', (data) => {
        errorOutput += data.toString();
      });

      semgrep.on('close', (code) => {
        if (code !== 0 && code !== 1) {
          reject(new Error(`Semgrep failed with code ${code}: ${errorOutput}`));
          return;
        }

        try {
          const results = JSON.parse(output);
          const vulnerabilities = results.results?.map((result: any) => this.mapSemgrepResultToVulnerability(result)) || [];

          resolve({
            tool: 'Semgrep',
            scan_id: scanId,
            status: 'completed',
            vulnerabilities,
            summary: this.calculateSummaryFromVulnerabilities(vulnerabilities),
            metadata: {
              scan_duration: 0,
              target: params.target,
              timestamp: new Date().toISOString()
            }
          });
        } catch (parseError) {
          reject(new Error(`Failed to parse Semgrep output: ${parseError instanceof Error ? parseError.message : 'Unknown error'}`));
        }
      });
    });
  }

  private mapSemgrepResultToVulnerability(result: any): Vulnerability {
    return {
      id: result.check_id,
      severity: this.mapSemgrepSeverity(result.extra?.severity),
      type: result.extra?.metadata?.category || 'security',
      description: result.extra?.message || result.message,
      file: result.path,
      line: result.start?.line || 0,
      remediation: result.extra?.fix ? 'Auto-fix available' : undefined
    };
  }

  private mapSemgrepSeverity(severity: string): string {
    const mapping: { [key: string]: string } = {
      'ERROR': 'high',
      'WARNING': 'medium',
      'INFO': 'low'
    };
    return mapping[severity] || 'medium';
  }

  private calculateSummary(issues: any[]): ScanResult['summary'] {
    const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    
    issues.forEach(issue => {
      const severity = issue.severity?.toLowerCase() || 'medium';
      summary.total++;
      
      if (severity === 'critical') summary.critical++;
      else if (severity === 'high') summary.high++;
      else if (severity === 'medium') summary.medium++;
      else summary.low++;
    });

    return summary;
  }

  private calculateSummaryFromVulnerabilities(vulnerabilities: Vulnerability[]): ScanResult['summary'] {
    const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    
    vulnerabilities.forEach(vuln => {
      summary.total++;
      
      if (vuln.severity === 'critical') summary.critical++;
      else if (vuln.severity === 'high') summary.high++;
      else if (vuln.severity === 'medium') summary.medium++;
      else summary.low++;
    });

    return summary;
  }

  private filterBySeverity(result: ScanResult, threshold?: string): ScanResult {
    if (!threshold) return result;

    const severityOrder = ['low', 'medium', 'high', 'critical'];
    const thresholdIndex = severityOrder.indexOf(threshold);
    
    if (thresholdIndex === -1) return result;

    const filteredVulnerabilities = result.vulnerabilities.filter(vuln => {
      const vulnIndex = severityOrder.indexOf(vuln.severity);
      return vulnIndex >= thresholdIndex;
    });

    return {
      ...result,
      vulnerabilities: filteredVulnerabilities,
      summary: this.calculateSummaryFromVulnerabilities(filteredVulnerabilities)
    };
  }

  private saveScanResult(result: ScanResult): void {
    const resultsDir = join(process.cwd(), 'scan-results');
    if (!existsSync(resultsDir)) {
      mkdirSync(resultsDir, { recursive: true });
    }
    const filePath = join(resultsDir, `${result.scan_id}.json`);
    writeFileSync(filePath, JSON.stringify(result, null, 2));
    logger.info('Scan result saved', { path: filePath });
  }

  private generateMarkdownReport(result: ScanResult): { filePath: string | null, content: string, error?: string } {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').split('T')[0];
    const fileName = `REPORTE_SAST_${result.scan_id}_${timestamp}.md`;
    
    // Usar target como directorio si es posible
    let outputDir = process.cwd();
    
    if (result.metadata.target) {
      try {
        const resolvedPath = path.resolve(result.metadata.target);
        if (existsSync(resolvedPath)) {
          const stats = statSync(resolvedPath);
          if (stats.isDirectory()) {
            outputDir = resolvedPath;
          } else {
            outputDir = path.dirname(resolvedPath);
          }
        }
      } catch (error) {
        logger.warn('Failed to use target path for report', { path: result.metadata.target, error });
      }
    }
    
    const filePath = join(outputDir, fileName);
    
    let markdown = `# Reporte de Escaneo de Seguridad SAST\n\n`;
    markdown += `**ID del Escaneo:** ${result.scan_id}\n`;
    markdown += `**Herramienta:** ${result.tool}\n`;
    markdown += `**Objetivo:** ${result.metadata.target}\n`;
    markdown += `**Fecha:** ${result.metadata.timestamp}\n`;
    markdown += `**Duración:** ${result.metadata.scan_duration}ms\n\n`;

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
      const bySeverity: { [key: string]: Vulnerability[] } = {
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
            const title = this.translateContent(vuln.type || 'Vulnerabilidad');
            const description = this.translateContent(vuln.description);

            markdown += `#### ${index + 1}. ${title}\n\n`;
            markdown += `**ID:** ${vuln.id}\n\n`;
            markdown += `**Descripción:** ${description}\n\n`;
            markdown += `**Archivo:** \`${vuln.file}:${vuln.line}\`\n\n`;
            
            if (vuln.remediation) {
                const remediation = this.translateContent(vuln.remediation);
                markdown += `**Solución:** ${remediation}\n\n`;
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
      'security': 'seguridad',
      'Auto-fix available': 'Corrección automática disponible',
      'Detected the use of eval().': 'Se detectó el uso de eval().',
      'eval() can be dangerous if used to evaluate dynamic content.': 'eval() puede ser peligroso si se usa para evaluar contenido dinámico.',
      'If this content can be input from outside the program, this may be a code injection vulnerability.': 'Si este contenido puede ser ingresado desde fuera del programa, esto puede ser una vulnerabilidad de inyección de código.',
      'Ensure evaluated content is not definable by external sources.': 'Asegúrese de que el contenido evaluado no sea definible por fuentes externas.',
      'Detected calls to child_process': 'Se detectaron llamadas a child_process',
      'This could lead to a command injection': 'Esto podría conducir a una inyección de comandos',
      'Detected possible user input going into': 'Se detectó posible entrada de usuario en',
      'This could possibly lead to a path traversal vulnerability': 'Esto podría conducir a una vulnerabilidad de Path Traversal',
      'SonarQube Docs API Key detected': 'Clave API de SonarQube Docs detectada',
      'Generic Secrets': 'Secretos Genéricos',
      'Hardcoded Secret': 'Secreto Hardcodeado',
      'Use parameterized queries': 'Utilice consultas parametrizadas',
      'Cross-Site Scripting': 'Cross-Site Scripting (XSS)',
      'SQL Injection': 'Inyección SQL',
      'Command Injection': 'Inyección de Comandos',
      'Path Traversal': 'Recorrido de Rutas (Path Traversal)'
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