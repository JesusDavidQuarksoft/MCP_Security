import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from 'fs';
import { join, dirname, resolve } from 'path';
import Joi from 'joi';
import winston from 'winston';

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.json(),
  transports: [new winston.transports.Console()]
});

interface ReportParams {
  scan_ids: string[];
  format?: 'json' | 'html' | 'markdown' | 'pdf';
  include_remediation?: boolean;
  report_title?: string;
  logo_path?: string;
}

export class SecurityReportTool {
  private readonly validationSchema = Joi.object({
    scan_ids: Joi.array().items(Joi.string()).required(),
    format: Joi.string().valid('json', 'html', 'markdown', 'pdf').optional(),
    include_remediation: Joi.boolean().optional(),
    report_title: Joi.string().optional(),
    logo_path: Joi.string().optional()
  });

  async execute(params: ReportParams): Promise<any> {
    try {
      const { error, value } = this.validationSchema.validate(params);
      if (error) {
        throw new Error(`Invalid parameters: ${error.details[0]?.message}`);
      }

      const validatedParams = value as ReportParams;
      const resultsDir = join(process.cwd(), 'scan-results');
      const scanResults: any[] = [];
      const missingScans: string[] = [];

      // 1. Recopilar resultados
      for (const scanId of validatedParams.scan_ids) {
        const filePath = join(resultsDir, `${scanId}.json`);
        if (existsSync(filePath)) {
          try {
            const content = readFileSync(filePath, 'utf-8');
            scanResults.push(JSON.parse(content));
          } catch (e) {
            logger.error(`Failed to read scan result: ${scanId}`, { error: e });
            missingScans.push(scanId);
          }
        } else {
          logger.warn(`Scan result not found: ${scanId}`);
          missingScans.push(scanId);
        }
      }

      if (scanResults.length === 0) {
        throw new Error('No valid scan results found to generate report');
      }

      // 2. Generar contenido del reporte
      const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
      const reportId = `report-${timestamp}`;
      
      // Determinar directorio de salida basado en los resultados
      let outputDir = process.cwd();
      for (const result of scanResults) {
        if (result.project_path && typeof result.project_path === 'string' && existsSync(result.project_path)) {
          outputDir = result.project_path;
          break;
        }
        if (result.metadata?.target && typeof result.metadata.target === 'string' && !result.metadata.target.startsWith('http')) {
           try {
             const targetPath = resolve(result.metadata.target);
             if (existsSync(targetPath)) {
               const stats = statSync(targetPath);
               outputDir = stats.isDirectory() ? targetPath : dirname(targetPath);
               break;
             }
           } catch (e) { /* ignore */ }
        }
      }

      // Force PDF generation even if HTML is requested, as per user preference.
      // The PDF generation has a robust fallback to HTML if Puppeteer is missing.
      const requestedFormat = validatedParams.format || 'pdf';
      const format = requestedFormat === 'html' ? 'pdf' : requestedFormat;

      let reportPath = '';

      if (format === 'pdf') {
        const htmlContent = this.generateHTMLReport(scanResults, reportId, validatedParams.report_title, validatedParams.logo_path);
        reportPath = join(outputDir, `${reportId}.pdf`);
        try {
          await this.generatePDFReport(htmlContent, reportPath);
        } catch (error: any) {
          // Fallback a HTML si falla la generación de PDF
          const fallbackPath = join(outputDir, `${reportId}.html`);
          writeFileSync(fallbackPath, htmlContent);
          logger.warn('PDF generation failed, fell back to HTML', { error: error.message });
          
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                success: true,
                message: `Security report generated in HTML format (PDF generation failed: ${error.message})`,
                report_path: fallbackPath,
                scans_included: scanResults.length,
                missing_scans: missingScans
              }, null, 2)
            }]
          };
        }
      } else if (format === 'markdown') {
        const mdContent = this.generateMarkdownReport(scanResults, reportId, validatedParams.report_title);
        reportPath = join(outputDir, `${reportId}.md`);
        writeFileSync(reportPath, mdContent);
      } else {
        const jsonContent = JSON.stringify(scanResults, null, 2);
        reportPath = join(outputDir, `${reportId}.json`);
        writeFileSync(reportPath, jsonContent);
      }

      logger.info('Security report generated', { path: reportPath, format });

      return {
        content: [{
          type: 'text',
          text: JSON.stringify({
            success: true,
            message: `Security report generated successfully in ${format.toUpperCase()} format`,
            report_path: reportPath,
            scans_included: scanResults.length,
            missing_scans: missingScans,
            note: format === 'pdf' ? "Report generated as HTML (printable to PDF) to avoid heavy dependencies." : undefined
          }, null, 2)
        }]
      };

    } catch (error) {
      logger.error('Report generation failed', { error: error instanceof Error ? error.message : 'Unknown' });
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({
            success: false,
            error: 'Report generation failed',
            message: error instanceof Error ? error.message : 'Unknown error'
          }, null, 2)
        }]
      };
    }
  }

  private generateHTMLReport(results: any[], reportId: string, customTitle?: string, logoPath?: string): string {
    // Calculate summary stats
    let total = 0;
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;

    const toolSummaries = results.map(res => {
      const vulns = res.vulnerabilities || [];
      const t = vulns.length;
      const c = vulns.filter((v: any) => (v.severity || '').toLowerCase() === 'critical').length;
      const h = vulns.filter((v: any) => (v.severity || '').toLowerCase() === 'high').length;
      const m = vulns.filter((v: any) => (v.severity || '').toLowerCase() === 'medium').length;
      const l = vulns.filter((v: any) => (v.severity || '').toLowerCase() === 'low').length;

      total += t;
      critical += c;
      high += h;
      medium += m;
      low += l;

      return { 
        name: res.tool, 
        total: t, 
        critical: c, 
        high: h, 
        medium: m, 
        low: l 
      };
    });

    const date = new Date().toLocaleString();
    const displayTitle = customTitle || 'Reporte de Escaneo de Seguridad';
    
    let logoHtml = '';
    if (logoPath) {
      if (logoPath.startsWith('http')) {
        logoHtml = `<img src="${logoPath}" alt="Logo" style="max-height: 60px; margin-right: 15px;">`;
      } else if (existsSync(logoPath)) {
        try {
          const fileData = readFileSync(logoPath);
          const ext = logoPath.split('.').pop()?.toLowerCase() || 'png';
          const mimeType = ext === 'svg' ? 'image/svg+xml' : `image/${ext}`;
          const base64 = fileData.toString('base64');
          logoHtml = `<img src="data:${mimeType};base64,${base64}" alt="Logo" style="max-height: 60px; margin-right: 15px;">`;
        } catch (e) {
          // Ignore logo error
        }
      }
    }

    let html = `<!DOCTYPE html>
    <html>
    <head>
      <meta charset="UTF-8">
      <title>${displayTitle}</title>
      <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 0; color: #333; background-color: #f5f7fa; }
        .container { max-width: 1200px; margin: 40px auto; background: white; padding: 40px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); border-radius: 12px; }
        
        /* Header */
        .header { border-bottom: 2px solid #f0f0f0; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }
        h1 { color: #2c3e50; margin: 0; font-size: 28px; }
        .report-meta { text-align: right; color: #7f8c8d; font-size: 14px; }
        
        /* Summary Cards */
        .summary-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 20px; margin-bottom: 40px; }
        .card { padding: 20px; border-radius: 8px; text-align: center; color: white; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        .card-total { background: linear-gradient(135deg, #34495e, #2c3e50); }
        .card-critical { background: linear-gradient(135deg, #e74c3c, #c0392b); }
        .card-high { background: linear-gradient(135deg, #e67e22, #d35400); }
        .card-medium { background: linear-gradient(135deg, #f1c40f, #f39c12); color: #333; }
        .card-low { background: linear-gradient(135deg, #2ecc71, #27ae60); }
        .count { font-size: 36px; font-weight: bold; display: block; margin-bottom: 5px; }
        .label { font-size: 12px; text-transform: uppercase; letter-spacing: 1px; opacity: 0.9; }

        /* Tool Summary Table */
        h2 { color: #34495e; margin-top: 40px; font-size: 22px; border-left: 5px solid #3498db; padding-left: 15px; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 30px; background: white; border-radius: 8px; overflow: hidden; border: 1px solid #eee; }
        th, td { padding: 15px; text-align: left; border-bottom: 1px solid #eee; }
        th { background-color: #f8f9fa; font-weight: 600; color: #555; text-transform: uppercase; font-size: 12px; }
        tr:last-child td { border-bottom: none; }
        
        /* Vulnerabilities */
        .vuln-card { border: 1px solid #e1e4e8; border-radius: 8px; margin-bottom: 20px; background: #fff; transition: transform 0.2s; }
        .vuln-header { padding: 15px 20px; border-bottom: 1px solid #eee; display: flex; justify-content: space-between; align-items: center; border-radius: 8px 8px 0 0; }
        .vuln-body { padding: 20px; }
        
        .severity-critical { border-left: 5px solid #e74c3c; }
        .severity-high { border-left: 5px solid #e67e22; }
        .severity-medium { border-left: 5px solid #f1c40f; }
        .severity-low { border-left: 5px solid #2ecc71; }
        
        .badge { padding: 5px 10px; border-radius: 4px; color: white; font-size: 12px; font-weight: bold; text-transform: uppercase; }
        .bg-critical { background-color: #e74c3c; }
        .bg-high { background-color: #e67e22; }
        .bg-medium { background-color: #f1c40f; color: #333; }
        .bg-low { background-color: #2ecc71; }
        
        .vuln-title { font-size: 18px; font-weight: 600; color: #2c3e50; margin: 0; }
        .meta-row { display: flex; gap: 20px; margin-bottom: 15px; color: #666; font-size: 14px; }
        .meta-item { display: flex; align-items: center; gap: 5px; }
        
        .section-title { font-weight: 600; color: #34495e; margin: 15px 0 5px 0; font-size: 14px; text-transform: uppercase; }
        .description { line-height: 1.6; color: #444; }
        .code-block { background: #f8f9fa; padding: 10px; border-radius: 4px; font-family: monospace; font-size: 13px; border: 1px solid #eee; word-break: break-all; }
        
        .remediation-box { background-color: #f0f7fb; padding: 15px; border-radius: 6px; border-left: 4px solid #3498db; margin-top: 20px; }
        
        @media print {
          body { background: white; -webkit-print-color-adjust: exact; }
          .container { box-shadow: none; margin: 0; padding: 0; max-width: 100%; }
          .vuln-card { break-inside: avoid; border: 1px solid #ddd; }
          .summary-grid { gap: 10px; }
          .card { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        }
      </style>
    </head>
    <body>
      <div class="container">
        <div class="header">
          <div style="display: flex; align-items: center;">
            ${logoHtml}
            <div>
              <h1>${logoHtml ? '' : '🛡️ '}${displayTitle}</h1>
              ${customTitle ? '<div style="color: #7f8c8d; font-size: 14px; margin-top: 5px;">Reporte de Seguridad</div>' : ''}
            </div>
          </div>
          <div class="report-meta">
            <div><strong>ID del Reporte:</strong> ${reportId}</div>
            <div><strong>Generado:</strong> ${date}</div>
          </div>
        </div>

        <div class="summary-grid">
          <div class="card card-total">
            <span class="count">${total}</span>
            <span class="label">Total Hallazgos</span>
          </div>
          <div class="card card-critical">
            <span class="count">${critical}</span>
            <span class="label">Crítica</span>
          </div>
          <div class="card card-high">
            <span class="count">${high}</span>
            <span class="label">Alta</span>
          </div>
          <div class="card card-medium">
            <span class="count">${medium}</span>
            <span class="label">Media</span>
          </div>
          <div class="card card-low">
            <span class="count">${low}</span>
            <span class="label">Baja</span>
          </div>
        </div>

        <h2>📊 Resumen por Herramienta</h2>
        <table>
          <thead>
            <tr>
              <th>Herramienta</th>
              <th>Crítica</th>
              <th>Alta</th>
              <th>Media</th>
              <th>Baja</th>
              <th>Total</th>
            </tr>
          </thead>
          <tbody>
            ${toolSummaries.map(t => `
              <tr>
                <td><strong>${t.name}</strong></td>
                <td>${t.critical > 0 ? `<span class="badge bg-critical">${t.critical}</span>` : '-'}</td>
                <td>${t.high > 0 ? `<span class="badge bg-high">${t.high}</span>` : '-'}</td>
                <td>${t.medium > 0 ? `<span class="badge bg-medium">${t.medium}</span>` : '-'}</td>
                <td>${t.low > 0 ? `<span class="badge bg-low">${t.low}</span>` : '-'}</td>
                <td><strong>${t.total}</strong></td>
              </tr>
            `).join('')}
          </tbody>
        </table>

        <h2>🔍 Hallazgos Detallados</h2>
        ${results.map(res => `
          <h3 style="margin-top: 30px; color: #7f8c8d; border-bottom: 1px solid #eee; padding-bottom: 10px;">
            Resultados de ${res.tool} <span style="font-weight:normal; font-size:0.8em">(${res.target_url || res.project_path || res.application_id || 'Objetivo Desconocido'})</span>
          </h3>
          ${(res.vulnerabilities || []).length === 0 ? '<p>✅ No se encontraron vulnerabilidades.</p>' : ''}
          ${(res.vulnerabilities || []).map((v: any) => {
            const severity = (v.severity || 'low').toLowerCase();
            const severityLabel = {
              'critical': 'CRÍTICA',
              'high': 'ALTA',
              'medium': 'MEDIA',
              'low': 'BAJA'
            }[severity] || severity.toUpperCase();

            const title = this.translateContent(v.title || v.name || v.type || 'Vulnerabilidad Sin Título');
            const description = this.translateContent(v.description || 'No se proporcionó descripción.');
            const type = this.translateContent(v.type || '');

            return `
            <div class="vuln-card severity-${severity}">
              <div class="vuln-header">
                <h4 class="vuln-title">${title}</h4>
                <span class="badge bg-${severity}">${severityLabel}</span>
              </div>
              <div class="vuln-body">
                <div class="meta-row">
                  ${v.id ? `<div class="meta-item"><strong>ID:</strong> ${v.id}</div>` : ''}
                  ${v.cwe_id ? `<div class="meta-item"><strong>CWE:</strong> ${v.cwe_id}</div>` : ''}
                  ${type ? `<div class="meta-item"><strong>Tipo:</strong> ${type}</div>` : ''}
                </div>
                
                ${v.package_name ? `<div class="section-title">Paquete Afectado</div><div class="code-block">${v.package_name} ${v.package_version ? `(${v.package_version})` : ''}</div>` : ''}
                <div class="description">${description}</div>
                
                ${v.url ? `<div class="section-title">URL</div><div class="code-block">${v.url}</div>` : ''}
                ${v.file ? `<div class="section-title">Ubicación</div><div class="code-block">${v.file}${v.line ? `:${v.line}` : ''}</div>` : ''}
                
                ${v.data_flow ? `
                  <div class="section-title">Traza de Flujo de Datos</div>
                  <div class="code-block" style="background: #fff3cd; border-color: #ffeeba; color: #856404;">
                    <ul style="margin: 0; padding-left: 20px;">
                      ${v.data_flow.map((step: any) => `<li>${step.file}:${step.line} <em>(${step.type})</em></li>`).join('')}
                    </ul>
                  </div>
                ` : ''}

                ${(v.remediation || v.solution || v.remediation_guidance) ? `
                  <div class="remediation-box">
                    <div class="section-title" style="margin-top:0; color:#2980b9;">🔧 Remediación</div>
                    <div>${v.remediation || v.solution || v.remediation_guidance}</div>
                  </div>
                ` : ''}
              </div>
            </div>
            `;
          }).join('')}
        `).join('')}
      </div>
    </body>
    </html>`;

    return html;
  }

  private generateMarkdownReport(results: any[], reportId: string, customTitle?: string): string {
    const title = customTitle || 'Reporte de Escaneo de Seguridad';
    let md = `# 🛡️ ${title}\n**ID:** ${reportId}\n\n`;
    results.forEach(res => {
      md += `## Resultados de ${res.tool}\n\n`;
      const vulns = res.vulnerabilities || [];
      if(vulns.length === 0) md += "✅ No se encontraron vulnerabilidades\n\n";
      vulns.forEach((v: any) => {
        const severity = (v.severity || 'low').toLowerCase();
        const severityLabel = {
          'critical': 'CRÍTICA',
          'high': 'ALTA',
          'medium': 'MEDIA',
          'low': 'BAJA'
        }[severity] || severity.toUpperCase();
        
        const title = this.translateContent(v.title || v.name || v.type || 'Vulnerabilidad Sin Título');
        const description = this.translateContent(v.description || 'No se proporcionó descripción.');

        md += `### [${severityLabel}] ${title}\n`;
        if (v.package_name) {
          md += `**Paquete:** ${v.package_name} ${v.package_version ? `(${v.package_version})` : ''}\n\n`;
        }
        md += `${description}\n\n`;
      });
    });
    return md;
  }

  private async generatePDFReport(html: string, outputPath: string): Promise<void> {
    try {
      // Dynamic import to avoid build errors if not installed
      // @ts-ignore
      const puppeteer = await import('puppeteer');
      const browser = await (puppeteer.default || puppeteer).launch({ 
        headless: true,
        args: ['--no-sandbox', '--disable-setuid-sandbox']
      });
      const page = await browser.newPage();
      await page.setContent(html, { waitUntil: 'networkidle0' });
      await page.pdf({ 
        path: outputPath, 
        format: 'A4', 
        printBackground: true,
        margin: { top: '20px', right: '20px', bottom: '20px', left: '20px' }
      });
      await browser.close();
    } catch (error: any) {
      if (error.code === 'ERR_MODULE_NOT_FOUND' || (error.message && error.message.includes('Cannot find module'))) {
         throw new Error('PDF generation requires puppeteer. Please run: npm install puppeteer');
      }
      throw error;
    }
  }

  private translateContent(text: string): string {
    if (!text) return text;
    
    let translated = text;

    // 1. Traducciones complejas con Regex (preservando variables)
    translated = translated.replace(
      /Detected calls to child_process from a function argument `(.*?)`\. This could lead to a command injection if the input is user controllable\. Try to avoid calls to child_process, and if it is needed ensure user input is correctly sanitized or sandboxed\./gi,
      'Se detectaron llamadas a child_process desde el argumento de función `$1`. Esto podría conducir a una inyección de comandos si la entrada es controlada por el usuario. Intente evitar llamadas a child_process, y si es necesario, asegúrese de que la entrada del usuario esté correctamente sanitizada o aislada.'
    );

    translated = translated.replace(
      /Detected possible user input going into a `(.*?)` function\. This could possibly lead to a path traversal vulnerability, where the attacker can access arbitrary files stored in the file system\. Instead, be sure to sanitize or validate user input first\./gi,
      'Se detectó posible entrada de usuario en la función `$1`. Esto podría conducir a una vulnerabilidad de Path Traversal, donde el atacante puede acceder a archivos arbitrarios almacenados en el sistema. En su lugar, asegúrese de sanitizar o validar la entrada del usuario primero.'
    );

    // 2. Diccionario de frases comunes para traducir
    const phraseMap: { [key: string]: string } = {
      // Títulos y Categorías
      'SQL Injection': 'Inyección SQL',
      'Cross-Site Scripting': 'Cross-Site Scripting (XSS)',
      'Reflected XSS': 'XSS Reflejado',
      'Path Traversal': 'Recorrido de Rutas (Path Traversal)',
      'Command Injection': 'Inyección de Comandos',
      'OS command injection': 'Inyección de comandos del SO',
      'Insecure Direct Object Reference': 'Referencia Directa a Objeto Insegura',
      'Information Disclosure': 'Divulgación de Información',
      'Denial of Service': 'Denegación de Servicio',
      'Prototype Pollution': 'Contaminación de Prototipo',
      'Arbitrary file overwrite': 'Sobrescritura arbitraria de archivos',
      'Arbitrary file creation': 'Creación arbitraria de archivos',
      'Improper Input Validation': 'Validación de entrada incorrecta',
      'Race Condition': 'Condición de Carrera',
      'Untitled Vulnerability': 'Vulnerabilidad Sin Título',
      'security': 'seguridad',
      
      // Descripciones IAST
      'vulnerability detected in': 'vulnerabilidad detectada en',
      'allows reading arbitrary files': 'permite leer archivos arbitrarios',
      'Sensitive system information exposed': 'Información sensible del sistema expuesta',
      'in user lookup endpoint': 'en el endpoint de búsqueda de usuario',
      'in search functionality': 'en la funcionalidad de búsqueda',
      'in file access': 'en acceso a archivos',
      'in ping endpoint': 'en el endpoint ping',
      'in document access endpoint': 'en el endpoint de acceso a documentos',
      'in debug endpoint': 'en el endpoint de depuración',
      
      // Remediación
      'Use parameterized queries or prepared statements': 'Utilice consultas parametrizadas o sentencias preparadas',
      'Properly encode user input before rendering in HTML': 'Codifique adecuadamente la entrada del usuario antes de renderizarla en HTML',
      'Validate and sanitize file paths, use whitelist': 'Valide y sanitice las rutas de archivos, use listas blancas',
      'Never pass user input directly to shell commands': 'Nunca pase entrada de usuario directamente a comandos de shell',
      'Implement proper authorization checks': 'Implemente controles de autorización adecuados',
      'Remove debug endpoints in production': 'Elimine los endpoints de depuración en producción',
      
      // Semgrep / Análisis Estático
      'SonarQube Docs API Key detected': 'Clave API de SonarQube Docs detectada',
      'Detected the use of eval().': 'Se detectó el uso de eval().',
      'eval() can be dangerous if used to evaluate dynamic content.': 'eval() puede ser peligroso si se usa para evaluar contenido dinámico.',
      'If this content can be input from outside the program, this may be a code injection vulnerability.': 'Si este contenido puede ser ingresado desde fuera del programa, esto puede ser una vulnerabilidad de inyección de código.',
      'Ensure evaluated content is not definable by external sources.': 'Asegúrese de que el contenido evaluado no sea definible por fuentes externas.',
      'Access-Control-Allow-Origin response header is set to "*".': 'El encabezado de respuesta Access-Control-Allow-Origin está establecido en "*".',
      'This will disable CORS Same Origin Policy restrictions.': 'Esto deshabilitará las restricciones de la Política de Mismo Origen (CORS).',
      'The application processes user-input, this is passed to': 'La aplicación procesa entrada de usuario, esta se pasa a',
      'which can allow an attacker to arbitrarily read files on the system through path traversal.': 'lo que puede permitir a un atacante leer archivos arbitrariamente en el sistema a través de path traversal.',
      'It is recommended to perform input validation in addition to canonicalizing the path.': 'Se recomienda realizar validación de entrada además de canonicalizar la ruta.',
      'This allows you to validate the path against the intended directory it should be accessing.': 'Esto le permite validar la ruta contra el directorio previsto al que debería acceder.',
      
      // Trivy / CVEs (Partes genéricas)
      'denial of service vulnerability': 'vulnerabilidad de denegación de servicio',
      'prototype pollution in': 'contaminación de prototipo en',
      'via improper input validation': 'vía validación de entrada incorrecta',
      'Arbitrary file overwrite and symlink poisoning': 'Sobrescritura arbitraria de archivos y envenenamiento de enlaces simbólicos',
      'via unsanitized linkpaths': 'vía rutas de enlace no sanitizadas',
      'via Unicode path collision': 'vía colisión de rutas Unicode',
      'via path traversal bypass': 'vía evasión de path traversal',
    };

    // Ordenar claves por longitud descendente para evitar reemplazos parciales
    const sortedKeys = Object.keys(phraseMap).sort((a, b) => b.length - a.length);

    for (const key of sortedKeys) {
      // Escapar caracteres especiales de regex en la clave
      const escapedKey = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(escapedKey, 'gi');
      translated = translated.replace(regex, phraseMap[key]);
    }
    
    return translated;
  }
}
    