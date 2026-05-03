"""
PyEcoGuard - Python生态智能卫士
主控制器模块
整合所有安全模块，提供统一的命令行界面和API接口
"""

import os
import sys
import argparse
import json
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime


class OutputFormat(Enum):
    TEXT = 'text'
    JSON = 'json'
    HTML = 'html'


@dataclass
class PyEcoGuardResult:
    scan_id: str
    timestamp: str
    target: str
    scan_type: str
    
    security_scan: Optional[Dict[str, Any]] = None
    nlp_analysis: Optional[Dict[str, Any]] = None
    threat_intel: Optional[Dict[str, Any]] = None
    supply_chain: Optional[Dict[str, Any]] = None
    refactor_suggestions: Optional[Dict[str, Any]] = None
    semantic_analysis: Optional[Dict[str, Any]] = None
    
    overall_risk_score: float = 0.0
    overall_status: str = 'unknown'
    summary: str = ''
    warnings: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'scan_id': self.scan_id,
            'timestamp': self.timestamp,
            'target': self.target,
            'scan_type': self.scan_type,
            'security_scan': self.security_scan,
            'nlp_analysis': self.nlp_analysis,
            'threat_intel': self.threat_intel,
            'supply_chain': self.supply_chain,
            'refactor_suggestions': self.refactor_suggestions,
            'semantic_analysis': self.semantic_analysis,
            'overall_risk_score': self.overall_risk_score,
            'overall_status': self.overall_status,
            'summary': self.summary,
            'warnings': self.warnings
        }


class PyEcoGuard:
    
    def __init__(self, config=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        
        self._security_scanner = None
        self._nlp_analyzer = None
        self._threat_intel = None
        self._supply_chain_detector = None
        self._refactor_analyzer = None
        self._semantic_analyzer = None
        self._rasp_protector = None
        
        self._initialized_modules: Dict[str, bool] = {}
    
    def _get_security_scanner(self):
        if self._security_scanner is None:
            from security_scanner import SecurityScanner
            self._security_scanner = SecurityScanner(self.config)
            self._initialized_modules['security_scanner'] = True
        return self._security_scanner
    
    def _get_nlp_analyzer(self):
        if self._nlp_analyzer is None:
            from nlp_analyzer import IntentAnalyzer
            self._nlp_analyzer = IntentAnalyzer(self.config)
            self._initialized_modules['nlp_analyzer'] = True
        return self._nlp_analyzer
    
    def _get_threat_intel(self):
        if self._threat_intel is None:
            from threat_intelligence import create_threat_intel
            self._threat_intel = create_threat_intel(self.config)
            self._initialized_modules['threat_intel'] = True
        return self._threat_intel
    
    def _get_supply_chain_detector(self):
        if self._supply_chain_detector is None:
            from supply_chain_detector import create_supply_chain_detector
            self._supply_chain_detector = create_supply_chain_detector(
                self.config,
                self._get_threat_intel(),
                self._get_nlp_analyzer()
            )
            self._initialized_modules['supply_chain_detector'] = True
        return self._supply_chain_detector
    
    def _get_refactor_analyzer(self):
        if self._refactor_analyzer is None:
            from code_refactor import create_refactor_analyzer
            self._refactor_analyzer = create_refactor_analyzer(self.config)
            self._initialized_modules['refactor_analyzer'] = True
        return self._refactor_analyzer
    
    def _get_semantic_analyzer(self, use_ml: bool = False):
        if self._semantic_analyzer is None:
            from semantic_analyzer import create_semantic_analyzer
            self._semantic_analyzer = create_semantic_analyzer(self.config, use_ml)
            self._initialized_modules['semantic_analyzer'] = True
        return self._semantic_analyzer
    
    def _get_rasp_protector(self):
        if self._rasp_protector is None:
            from rasp_protector import get_rasp_protector
            self._rasp_protector = get_rasp_protector()
            self._initialized_modules['rasp_protector'] = True
        return self._rasp_protector
    
    def scan_file(
        self,
        file_path: str,
        enable_security: bool = True,
        enable_nlp: bool = True,
        enable_threat_intel: bool = True,
        enable_supply_chain: bool = True,
        enable_refactor: bool = True,
        enable_semantic: bool = False,
        use_ml_model: bool = False
    ) -> PyEcoGuardResult:
        import hashlib
        import time
        
        start_time = time.time()
        file_path = Path(file_path)
        
        scan_id = hashlib.md5(f"{file_path}:{datetime.now().isoformat()}".encode()).hexdigest()[:12]
        
        result = PyEcoGuardResult(
            scan_id=scan_id,
            timestamp=datetime.now().isoformat(),
            target=str(file_path),
            scan_type='file'
        )
        
        if not file_path.exists():
            result.warnings.append(f'文件不存在: {file_path}')
            result.overall_status = 'error'
            return result
        
        is_dependency_file = self._is_dependency_file(file_path)
        is_python_file = file_path.suffix == '.py'
        
        if enable_security and is_python_file:
            try:
                scanner = self._get_security_scanner()
                scan_result = scanner.scan_file(str(file_path))
                result.security_scan = scan_result.to_dict()
            except Exception as e:
                result.warnings.append(f'安全扫描出错: {str(e)}')
        
        if enable_nlp and is_python_file:
            try:
                nlp = self._get_nlp_analyzer()
                nlp_result = nlp.analyze_file(str(file_path))
                result.nlp_analysis = nlp_result.to_dict()
            except Exception as e:
                result.warnings.append(f'NLP分析出错: {str(e)}')
        
        if enable_supply_chain:
            try:
                supply_chain = self._get_supply_chain_detector()
                
                if is_dependency_file:
                    sc_result = supply_chain.scan_dependency_file(str(file_path))
                    result.supply_chain = sc_result.to_dict()
                elif is_python_file:
                    dep_info = self._extract_dependencies_from_code(str(file_path))
                    if dep_info:
                        sc_results = []
                        for dep in dep_info:
                            sc_res = supply_chain.check_package_name(dep)
                            sc_results.extend(sc_res)
                        if sc_results:
                            result.supply_chain = {
                                'file_path': str(file_path),
                                'detections': [d.to_dict() for d in sc_results],
                                'dependencies': dep_info
                            }
            except Exception as e:
                result.warnings.append(f'供应链检测出错: {str(e)}')
        
        if enable_refactor and is_python_file:
            try:
                refactor = self._get_refactor_analyzer()
                refactor_result = refactor.analyze_file(str(file_path))
                result.refactor_suggestions = refactor_result.to_dict()
            except Exception as e:
                result.warnings.append(f'重构建议分析出错: {str(e)}')
        
        if enable_threat_intel:
            try:
                threat_intel = self._get_threat_intel()
                dependencies = self._extract_dependencies(str(file_path))
                
                if dependencies:
                    threat_results = []
                    for dep_name, dep_version in dependencies.items():
                        tr = threat_intel.query_package(dep_name, dep_version)
                        if tr.is_malicious or tr.threats:
                            threat_results.append(tr.to_dict())
                    
                    if threat_results:
                        result.threat_intel = {
                            'dependencies_scanned': len(dependencies),
                            'threats_found': threat_results
                        }
            except Exception as e:
                result.warnings.append(f'威胁情报查询出错: {str(e)}')
        
        if enable_semantic and is_python_file:
            try:
                semantic_analyzer = self._get_semantic_analyzer(use_ml=use_ml_model)
                
                existing_vulns = []
                if result.security_scan:
                    existing_vulns = result.security_scan.get('vulnerabilities', [])
                
                semantic_result = semantic_analyzer.analyze_file(
                    str(file_path),
                    existing_vulnerabilities=existing_vulns
                )
                
                result.semantic_analysis = semantic_result.to_dict()
                
                if semantic_result.false_positive_filtered:
                    result.warnings.append(
                        f"语义分析过滤了 {len(semantic_result.false_positive_filtered)} 个误报"
                    )
                
                if semantic_result.high_confidence_findings:
                    result.warnings.append(
                        f"语义分析确认了 {len(semantic_result.high_confidence_findings)} 个高置信度漏洞"
                    )
                    
            except Exception as e:
                result.warnings.append(f'语义分析出错: {str(e)}')
        
        result.overall_risk_score = self._calculate_overall_risk(result)
        result.overall_status = self._determine_status(result.overall_risk_score)
        result.summary = self._generate_summary(result)
        
        return result
    
    def scan_directory(
        self,
        directory_path: str,
        enable_security: bool = True,
        enable_nlp: bool = True,
        enable_threat_intel: bool = True,
        enable_supply_chain: bool = True,
        enable_refactor: bool = True,
        enable_semantic: bool = False,
        use_ml_model: bool = False,
        recursive: bool = True
    ) -> List[PyEcoGuardResult]:
        directory_path = Path(directory_path)
        
        if not directory_path.is_dir():
            return [self.scan_file(
                str(directory_path),
                enable_security,
                enable_nlp,
                enable_threat_intel,
                enable_supply_chain,
                enable_refactor,
                enable_semantic,
                use_ml_model
            )]
        
        results = []
        
        for root, dirs, files in os.walk(str(directory_path)):
            excluded_dirs = self.config.security.excluded_dirs
            dirs_to_remove = [d for d in dirs if d in excluded_dirs]
            for d in dirs_to_remove:
                dirs.remove(d)
            
            for file in files:
                file_path = Path(root) / file
                
                should_scan = False
                if file.endswith('.py'):
                    should_scan = True
                elif self._is_dependency_file(file_path):
                    should_scan = True
                
                if should_scan:
                    result = self.scan_file(
                        str(file_path),
                        enable_security,
                        enable_nlp,
                        enable_threat_intel,
                        enable_supply_chain,
                        enable_refactor,
                        enable_semantic,
                        use_ml_model
                    )
                    results.append(result)
            
            if not recursive:
                break
        
        return results
    
    def check_package(self, package_name: str, package_version: Optional[str] = None) -> Dict[str, Any]:
        threat_intel = self._get_threat_intel()
        supply_chain = self._get_supply_chain_detector()
        
        threat_result = threat_intel.query_package(package_name, package_version)
        sc_detections = supply_chain.check_package_name(package_name)
        
        return {
            'package_name': package_name,
            'package_version': package_version,
            'is_malicious': threat_result.is_malicious or bool(sc_detections),
            'threat_intel': threat_result.to_dict(),
            'supply_chain_detections': [d.to_dict() for d in sc_detections],
            'risk_score': max(
                threat_result.risk_score,
                self._calculate_supply_chain_risk(sc_detections)
            )
        }
    
    def update_threat_intelligence(self, force: bool = False) -> Dict[str, Any]:
        threat_intel = self._get_threat_intel()
        return threat_intel.update_threats(force)
    
    def get_status(self) -> Dict[str, Any]:
        status = {
            'version': self.config.version,
            'initialized_modules': self._initialized_modules,
            'configuration': {
                'log_level': self.config.log_level,
                'output_format': self.config.output_format
            }
        }
        
        if 'threat_intel' in self._initialized_modules:
            threat_intel = self._get_threat_intel()
            status['threat_intel'] = threat_intel.get_status()
        
        return status
    
    def _is_dependency_file(self, file_path: Path) -> bool:
        dependency_files = {
            'requirements.txt',
            'setup.py',
            'pyproject.toml',
            'setup.cfg',
            'Pipfile',
            'Pipfile.lock',
            'poetry.lock'
        }
        
        file_name = file_path.name.lower()
        
        if file_name in dependency_files:
            return True
        
        if file_name.endswith('.txt') and 'requirements' in file_name:
            return True
        
        return False
    
    def _extract_dependencies(self, file_path: Path) -> Dict[str, str]:
        dependencies = {}
        
        if file_path.name == 'requirements.txt' or file_path.name.endswith('-requirements.txt'):
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith('#') or line.startswith('-'):
                            continue
                        
                        dep = self._parse_requirement_line(line)
                        if dep:
                            dependencies[dep['name']] = dep.get('version', '')
            except Exception:
                pass
        
        return dependencies
    
    def _parse_requirement_line(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.split('#')[0].strip()
        
        extras_match = re.search(r'\[([^\]]+)\]', line)
        if extras_match:
            line = line[:extras_match.start()] + line[extras_match.end():]
        
        version_match = re.search(r'([<>=!~]+.*)$', line)
        if version_match:
            version = version_match.group(1).strip()
            name = line[:version_match.start()].strip()
        else:
            version = ''
            name = line.strip()
        
        name = re.split(r'[<>=!~; \[]', name)[0].strip()
        
        if not name:
            return None
        
        return {'name': name, 'version': version}
    
    def _extract_dependencies_from_code(self, file_path: str) -> List[str]:
        dependencies = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = ast.parse(source_code)
            
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        dependencies.append(alias.name.split('.')[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    dependencies.append(node.module.split('.')[0])
        
        except Exception:
            pass
        
        return list(set(dependencies))
    
    def _calculate_overall_risk(self, result: PyEcoGuardResult) -> float:
        risk_score = 0.0
        weight_count = 0
        
        fp_filtered = 0
        high_conf_count = 0
        semantic_risk = 0.0
        
        if result.semantic_analysis:
            fp_filtered = len(result.semantic_analysis.get('false_positive_filtered', []))
            high_conf_count = len(result.semantic_analysis.get('high_confidence_findings', []))
            semantic_risk = result.semantic_analysis.get('risk_score', 0.0)
            
            risk_score += semantic_risk * 0.3
            weight_count += 1
        
        if result.security_scan:
            sec_vulns = result.security_scan.get('vulnerabilities', [])
            
            adjusted_vulns = len(sec_vulns) - fp_filtered
            adjusted_vulns = max(adjusted_vulns, 0)
            
            if sec_vulns:
                sec_risk = 0.0
                for vuln in sec_vulns:
                    severity = vuln.get('severity', 'info')
                    confidence = vuln.get('confidence', 0.5)
                    
                    severity_weights = {
                        'critical': 0.3,
                        'high': 0.2,
                        'medium': 0.1,
                        'low': 0.05,
                        'info': 0.02
                    }
                    
                    base_weight = severity_weights.get(severity, 0.02)
                    
                    if confidence > 0.7:
                        base_weight *= 1.2
                    elif confidence < 0.3:
                        base_weight *= 0.5
                    
                    sec_risk += base_weight
                
                if fp_filtered > 0:
                    sec_risk *= max(0.3, 1.0 - fp_filtered * 0.2)
                
                if high_conf_count > 0:
                    sec_risk += high_conf_count * 0.1
                
                risk_score += min(sec_risk, 0.6)
                weight_count += 1
        
        if result.nlp_analysis:
            nlp_risk = result.nlp_analysis.get('risk_assessment', 'safe')
            risk_weights = {
                'critical': 0.8,
                'high': 0.6,
                'medium': 0.4,
                'low': 0.2,
                'safe': 0.0
            }
            risk_score += risk_weights.get(nlp_risk, 0.0) * 0.7
            weight_count += 1
        
        if result.supply_chain:
            sc_risk = result.supply_chain.get('risk_score', 0.0)
            risk_score += sc_risk * 0.8
            weight_count += 1
        
        if result.threat_intel:
            threats = result.threat_intel.get('threats_found', [])
            if threats:
                ti_risk = 0.0
                for threat in threats:
                    ti_risk += threat.get('risk_score', 0.1)
                risk_score += min(ti_risk, 0.7)
                weight_count += 1
        
        return min(risk_score, 1.0)
    
    def _calculate_supply_chain_risk(self, detections: List) -> float:
        risk_score = 0.0
        
        for detection in detections:
            severity = detection.severity if hasattr(detection, 'severity') else 'high'
            severity_weights = {
                'critical': 0.8,
                'high': 0.6,
                'medium': 0.4,
                'low': 0.2
            }
            risk_score += severity_weights.get(severity, 0.3)
        
        return min(risk_score, 1.0)
    
    def _determine_status(self, risk_score: float) -> str:
        if risk_score >= 0.7:
            return 'critical'
        elif risk_score >= 0.5:
            return 'high_risk'
        elif risk_score >= 0.3:
            return 'medium_risk'
        elif risk_score >= 0.1:
            return 'low_risk'
        else:
            return 'safe'
    
    def _generate_summary(self, result: PyEcoGuardResult) -> str:
        parts = []
        
        status_messages = {
            'critical': '检测到严重安全风险，需要立即处理',
            'high_risk': '检测到高风险问题，建议尽快处理',
            'medium_risk': '检测到中等风险问题，建议审查',
            'low_risk': '检测到低风险问题，建议关注',
            'safe': '未检测到明显安全风险',
            'error': '扫描过程中出现错误',
            'unknown': '扫描结果未知'
        }
        
        parts.append(f"状态: {status_messages.get(result.overall_status, '未知')}")
        parts.append(f"总体风险评分: {result.overall_risk_score:.2%}")
        
        if result.security_scan:
            vuln_count = len(result.security_scan.get('vulnerabilities', []))
            if vuln_count > 0:
                parts.append(f"安全漏洞: {vuln_count} 个")
        
        if result.nlp_analysis:
            intent = result.nlp_analysis.get('primary_intent', 'unknown')
            parts.append(f"代码意图: {intent}")
        
        if result.supply_chain:
            det_count = len(result.supply_chain.get('detections', []))
            if det_count > 0:
                parts.append(f"供应链威胁: {det_count} 个")
        
        if result.warnings:
            parts.append(f"警告: {len(result.warnings)} 个")
        
        return " | ".join(parts)


def format_output(result: PyEcoGuardResult, output_format: str) -> str:
    if output_format == 'json':
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    
    elif output_format == 'text':
        lines = []
        lines.append("=" * 60)
        lines.append("PyEcoGuard 扫描报告")
        lines.append("=" * 60)
        lines.append(f"扫描ID: {result.scan_id}")
        lines.append(f"扫描时间: {result.timestamp}")
        lines.append(f"目标: {result.target}")
        lines.append(f"扫描类型: {result.scan_type}")
        lines.append("-" * 60)
        lines.append(f"总体状态: {result.overall_status.upper()}")
        lines.append(f"总体风险评分: {result.overall_risk_score:.2%}")
        lines.append(f"摘要: {result.summary}")
        
        if result.warnings:
            lines.append("-" * 60)
            lines.append("警告:")
            for warning in result.warnings:
                lines.append(f"  - {warning}")
        
        if result.security_scan:
            lines.append("-" * 60)
            lines.append("安全扫描结果:")
            vulns = result.security_scan.get('vulnerabilities', [])
            if vulns:
                for i, vuln in enumerate(vulns, 1):
                    lines.append(f"\n  [{i}] {vuln.get('severity', 'info').upper()}: {vuln.get('category', 'unknown')}")
                    lines.append(f"      描述: {vuln.get('description', '')}")
                    lines.append(f"      位置: 第 {vuln.get('line_number', 0)} 行")
                    if vuln.get('code_snippet'):
                        lines.append(f"      代码: {vuln.get('code_snippet')}")
                    if vuln.get('remediation'):
                        lines.append(f"      修复建议: {vuln.get('remediation')}")
            else:
                lines.append("  未检测到安全漏洞")
        
        if result.nlp_analysis:
            lines.append("-" * 60)
            lines.append("NLP意图分析结果:")
            lines.append(f"  主要意图: {result.nlp_analysis.get('primary_intent', 'unknown')}")
            lines.append(f"  置信度: {result.nlp_analysis.get('confidence', 0):.2%}")
            lines.append(f"  风险评估: {result.nlp_analysis.get('risk_assessment', 'safe')}")
            
            suspicious = result.nlp_analysis.get('suspicious_patterns', [])
            if suspicious:
                lines.append(f"  可疑模式: {', '.join(suspicious)}")
        
        if result.semantic_analysis:
            lines.append("-" * 60)
            lines.append("语义分析结果 (CodeBERT/启发式):")
            lines.append(f"  总体风险等级: {result.semantic_analysis.get('overall_risk', 'unknown').upper()}")
            lines.append(f"  风险评分: {result.semantic_analysis.get('risk_score', 0):.2%}")
            lines.append(f"  分析摘要: {result.semantic_analysis.get('analysis_summary', '')}")
            
            contextual_findings = result.semantic_analysis.get('contextual_findings', [])
            if contextual_findings:
                lines.append(f"\n  上下文发现 ({len(contextual_findings)} 项):")
                for i, finding in enumerate(contextual_findings[:5], 1):
                    func = finding.get('function', 'anonymous')
                    risk = finding.get('risk_level', 'unknown')
                    lines.append(f"    [{i}] 函数: {func}")
                    lines.append(f"        风险等级: {risk.upper()}")
                    if finding.get('is_user_input_dependent'):
                        lines.append(f"        依赖用户输入: 是")
            
            fp_filtered = result.semantic_analysis.get('false_positive_filtered', [])
            if fp_filtered:
                lines.append(f"\n  过滤的误报 ({len(fp_filtered)} 项):")
                for i, fp in enumerate(fp_filtered[:3], 1):
                    orig = fp.get('original_vulnerability', {})
                    reason = fp.get('reason', 'unknown')
                    lines.append(f"    [{i}] {orig.get('category', 'unknown')}: {reason}")
            
            high_conf = result.semantic_analysis.get('high_confidence_findings', [])
            if high_conf:
                lines.append(f"\n  高置信度漏洞 ({len(high_conf)} 项):")
                for i, hc in enumerate(high_conf[:3], 1):
                    vuln = hc.get('vulnerability', {})
                    conf = hc.get('adjusted_confidence', 0)
                    lines.append(f"    [{i}] {vuln.get('category', 'unknown')}: 置信度 {conf:.2%}")
        
        if result.supply_chain:
            lines.append("-" * 60)
            lines.append("供应链安全检测结果:")
            detections = result.supply_chain.get('detections', [])
            if detections:
                for i, det in enumerate(detections, 1):
                    lines.append(f"\n  [{i}] {det.get('severity', 'high').upper()}: {det.get('attack_type', 'unknown')}")
                    lines.append(f"      标题: {det.get('title', '')}")
                    lines.append(f"      描述: {det.get('description', '')}")
                    if det.get('package_name'):
                        lines.append(f"      包名: {det.get('package_name')}")
                    if det.get('mitigation'):
                        lines.append(f"      缓解措施: {det.get('mitigation')}")
            else:
                lines.append("  未检测到供应链威胁")
        
        if result.refactor_suggestions:
            lines.append("-" * 60)
            lines.append("重构建议:")
            suggestions = result.refactor_suggestions.get('suggestions', [])
            if suggestions:
                by_category = {}
                for sug in suggestions:
                    cat = sug.get('category', 'unknown')
                    if cat not in by_category:
                        by_category[cat] = []
                    by_category[cat].append(sug)
                
                for cat, cat_suggestions in by_category.items():
                    lines.append(f"\n  类别: {cat.upper()} ({len(cat_suggestions)} 条)")
                    for i, sug in enumerate(cat_suggestions[:5], 1):
                        lines.append(f"    [{i}] {sug.get('title', '')}")
                        lines.append(f"        位置: 第 {sug.get('line_number', 0)} 行")
                        if sug.get('suggested_code'):
                            lines.append(f"        建议: {sug.get('suggested_code')}")
                    
                    if len(cat_suggestions) > 5:
                        lines.append(f"        ... 还有 {len(cat_suggestions) - 5} 条建议")
            else:
                lines.append("  无重构建议")
        
        lines.append("=" * 60)
        
        return "\n".join(lines)
    
    else:
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(
        prog='pyecoguard',
        description='PyEcoGuard - Python生态智能卫士',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  pyecoguard scan myscript.py                    # 扫描单个Python文件
  pyecoguard scan ./myproject/                    # 扫描整个项目目录
  pyecoguard check requests                       # 检查特定包的安全性
  pyecoguard update-threats                       # 更新威胁情报数据库
  pyecoguard status                               # 显示系统状态
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='可用命令')
    
    scan_parser = subparsers.add_parser('scan', help='扫描文件或目录')
    scan_parser.add_argument('target', help='要扫描的文件或目录路径')
    scan_parser.add_argument(
        '-o', '--output',
        choices=['text', 'json', 'html'],
        default='text',
        help='输出格式 (默认: text)'
    )
    scan_parser.add_argument(
        '--no-security',
        action='store_true',
        help='禁用安全扫描'
    )
    scan_parser.add_argument(
        '--no-nlp',
        action='store_true',
        help='禁用NLP意图分析'
    )
    scan_parser.add_argument(
        '--no-threat-intel',
        action='store_true',
        help='禁用威胁情报查询'
    )
    scan_parser.add_argument(
        '--no-supply-chain',
        action='store_true',
        help='禁用供应链检测'
    )
    scan_parser.add_argument(
        '--no-refactor',
        action='store_true',
        help='禁用重构建议'
    )
    scan_parser.add_argument(
        '--recursive', '-r',
        action='store_true',
        default=True,
        help='递归扫描子目录 (默认: True)'
    )
    scan_parser.add_argument(
        '--save-report',
        type=str,
        help='将报告保存到指定文件'
    )
    scan_parser.add_argument(
        '--enable-semantic',
        action='store_true',
        help='启用语义分析 (启发式分析 + 可选ML模型)'
    )
    scan_parser.add_argument(
        '--use-ml-model',
        action='store_true',
        help='使用CodeBERT等机器学习模型进行语义分析 (需要transformers库)'
    )
    
    check_parser = subparsers.add_parser('check', help='检查特定包的安全性')
    check_parser.add_argument('package', help='要检查的包名')
    check_parser.add_argument(
        '-v', '--version',
        help='包版本 (可选)'
    )
    check_parser.add_argument(
        '-o', '--output',
        choices=['text', 'json'],
        default='text',
        help='输出格式 (默认: text)'
    )
    
    update_parser = subparsers.add_parser('update-threats', help='更新威胁情报数据库')
    update_parser.add_argument(
        '--force',
        action='store_true',
        help='强制更新，忽略更新间隔'
    )
    
    status_parser = subparsers.add_parser('status', help='显示系统状态')
    
    config_parser = subparsers.add_parser('config', help='查看或编辑配置')
    config_parser.add_argument(
        '--show',
        action='store_true',
        help='显示当前配置'
    )
    config_parser.add_argument(
        '--reset',
        action='store_true',
        help='重置为默认配置'
    )
    
    args = parser.parse_args()
    
    if args.command is None:
        parser.print_help()
        return
    
    try:
        from config import get_config
        config = get_config()
        guard = PyEcoGuard(config)
        
        if args.command == 'scan':
            target_path = Path(args.target)
            
            if not target_path.exists():
                print(f"错误: 目标不存在: {args.target}")
                sys.exit(1)
            
            is_dir = target_path.is_dir()
            
            if is_dir:
                results = guard.scan_directory(
                    str(target_path),
                    enable_security=not args.no_security,
                    enable_nlp=not args.no_nlp,
                    enable_threat_intel=not args.no_threat_intel,
                    enable_supply_chain=not args.no_supply_chain,
                    enable_refactor=not args.no_refactor,
                    enable_semantic=getattr(args, 'enable_semantic', False),
                    use_ml_model=getattr(args, 'use_ml_model', False),
                    recursive=args.recursive
                )
                
                if args.output == 'json':
                    output = json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False)
                else:
                    output_parts = []
                    for result in results:
                        output_parts.append(format_output(result, args.output))
                    output = "\n\n".join(output_parts)
                
                print(output)
                
                if args.save_report:
                    with open(args.save_report, 'w', encoding='utf-8') as f:
                        f.write(output)
                    print(f"\n报告已保存到: {args.save_report}")
            
            else:
                result = guard.scan_file(
                    str(target_path),
                    enable_security=not args.no_security,
                    enable_nlp=not args.no_nlp,
                    enable_threat_intel=not args.no_threat_intel,
                    enable_supply_chain=not args.no_supply_chain,
                    enable_refactor=not args.no_refactor,
                    enable_semantic=getattr(args, 'enable_semantic', False),
                    use_ml_model=getattr(args, 'use_ml_model', False)
                )
                
                output = format_output(result, args.output)
                print(output)
                
                if args.save_report:
                    with open(args.save_report, 'w', encoding='utf-8') as f:
                        f.write(output)
                    print(f"\n报告已保存到: {args.save_report}")
        
        elif args.command == 'check':
            result = guard.check_package(args.package, args.version)
            
            if args.output == 'json':
                print(json.dumps(result, indent=2, ensure_ascii=False))
            else:
                lines = []
                lines.append("=" * 60)
                lines.append(f"包安全性检查报告: {result['package_name']}")
                if result['package_version']:
                    lines.append(f"版本: {result['package_version']}")
                lines.append("=" * 60)
                lines.append(f"\n是否恶意: {'是' if result['is_malicious'] else '否'}")
                lines.append(f"风险评分: {result['risk_score']:.2%}")
                
                threats = result['threat_intel'].get('threats', [])
                if threats:
                    lines.append("\n威胁情报:")
                    for threat in threats:
                        lines.append(f"  - {threat.get('title', '未知威胁')}")
                        lines.append(f"    严重程度: {threat.get('severity', 'unknown')}")
                        lines.append(f"    描述: {threat.get('description', '')}")
                
                sc_detections = result.get('supply_chain_detections', [])
                if sc_detections:
                    lines.append("\n供应链检测:")
                    for det in sc_detections:
                        lines.append(f"  - {det.get('title', '未知检测')}")
                        lines.append(f"    类型: {det.get('attack_type', 'unknown')}")
                        lines.append(f"    描述: {det.get('description', '')}")
                
                lines.append("=" * 60)
                print("\n".join(lines))
        
        elif args.command == 'update-threats':
            print("正在更新威胁情报数据库...")
            result = guard.update_threat_intelligence(force=args.force)
            
            if result['status'] == 'completed':
                stats = result.get('stats', {})
                print(f"更新完成!")
                print(f"  新增威胁: {stats.get('added', 0)}")
                print(f"  更新威胁: {stats.get('updated', 0)}")
                print(f"  移除威胁: {stats.get('removed', 0)}")
                if stats.get('errors'):
                    print(f"  错误: {len(stats['errors'])}")
            elif result['status'] == 'skipped':
                print(f"跳过更新: {result.get('reason', 'unknown reason')}")
        
        elif args.command == 'status':
            status = guard.get_status()
            print("=" * 60)
            print("PyEcoGuard 系统状态")
            print("=" * 60)
            print(f"\n版本: {status.get('version', 'unknown')}")
            
            init_mods = status.get('initialized_modules', {})
            print(f"\n已初始化模块:")
            for mod, status_val in init_mods.items():
                print(f"  - {mod}: {'已就绪' if status_val else '未就绪'}")
            
            if 'threat_intel' in status:
                ti_status = status['threat_intel']
                print(f"\n威胁情报状态:")
                print(f"  总威胁数: {ti_status.get('total_threats', 0)}")
                print(f"  最后更新: {ti_status.get('last_update', 'never')}")
                print(f"  包索引大小: {ti_status.get('package_index_size', 0)}")
            
            config_status = status.get('configuration', {})
            print(f"\n配置:")
            print(f"  日志级别: {config_status.get('log_level', 'INFO')}")
            print(f"  输出格式: {config_status.get('output_format', 'text')}")
            
            print("\n" + "=" * 60)
        
        elif args.command == 'config':
            if args.show:
                config_dict = config.to_dict()
                print(json.dumps(config_dict, indent=2, ensure_ascii=False))
            elif args.reset:
                from config import PyEcoGuardConfig
                PyEcoGuardConfig._instance = None
                new_config = PyEcoGuardConfig()
                new_config.save_to_file()
                print("配置已重置为默认值")
        
    except KeyboardInterrupt:
        print("\n操作已取消")
        sys.exit(0)
    except Exception as e:
        print(f"错误: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
