"""
PyEcoGuard - Python生态智能卫士
静态代码分析模块
使用抽象语法树(AST)进行安全漏洞检测
"""

import ast
import re
import os
import fnmatch
from pathlib import Path
from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict


class Severity(Enum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'
    INFO = 'info'


@dataclass
class Vulnerability:
    severity: Severity
    category: str
    description: str
    file_path: str
    line_number: int
    column: int = 0
    code_snippet: str = ''
    remediation: str = ''
    confidence: float = 1.0
    cve_reference: Optional[str] = None
    cwe_reference: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'severity': self.severity.value,
            'category': self.category,
            'description': self.description,
            'file_path': self.file_path,
            'line_number': self.line_number,
            'column': self.column,
            'code_snippet': self.code_snippet,
            'remediation': self.remediation,
            'confidence': self.confidence,
            'cve_reference': self.cve_reference,
            'cwe_reference': self.cwe_reference
        }


@dataclass
class ScanResult:
    file_path: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)
    scan_time_ms: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'file_path': self.file_path,
            'vulnerabilities': [v.to_dict() for v in self.vulnerabilities],
            'statistics': self.statistics,
            'scan_time_ms': self.scan_time_ms
        }


class SecurityVisitor(ast.NodeVisitor):
    
    def __init__(self, file_path: str, source_code: str, enabled_checks: List[str]):
        self.file_path = file_path
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.enabled_checks = enabled_checks
        self.vulnerabilities: List[Vulnerability] = []
        self.imports: Set[str] = set()
        self.defined_functions: Set[str] = set()
        self.function_parameters: Dict[str, List[str]] = defaultdict(list)
        self.current_function: Optional[str] = None
        self.current_scope_vars: Set[str] = set()
        self.statistics = {
            'total_nodes': 0,
            'imports': 0,
            'function_definitions': 0,
            'class_definitions': 0,
            'calls': 0,
            'assignments': 0
        }
        
        self._patterns = {
            'hardcoded_password': re.compile(
                r'(password|passwd|pwd|secret|api_key|apikey|token|auth)\s*[=:]\s*[\'"].*[\'"]',
                re.IGNORECASE
            ),
            'hardcoded_ip': re.compile(
                r'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)',
                re.MULTILINE
            ),
            'sql_pattern': re.compile(
                r'(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION)\s+.*',
                re.IGNORECASE | re.MULTILINE
            ),
            'system_commands': re.compile(
                r'(rm\s+-rf|chmod\s+777|curl\s+\|.*bash|wget\s+\|.*sh)',
                re.IGNORECASE
            )
        }
        
        self._dangerous_functions = {
            'eval': {
                'severity': Severity.CRITICAL,
                'category': 'command_injection',
                'description': '使用了危险的eval()函数，可能导致任意代码执行',
                'remediation': '避免使用eval()，使用ast.literal_eval()或特定的解析器替代',
                'cwe': 'CWE-94'
            },
            'exec': {
                'severity': Severity.CRITICAL,
                'category': 'command_injection',
                'description': '使用了危险的exec()函数，可能导致任意代码执行',
                'remediation': '避免使用exec()，重构代码以使用更安全的替代方案',
                'cwe': 'CWE-94'
            },
            'os.system': {
                'severity': Severity.HIGH,
                'category': 'command_injection',
                'description': '使用os.system执行系统命令，可能存在命令注入风险',
                'remediation': '使用subprocess.run()替代，避免shell=True',
                'cwe': 'CWE-78'
            },
            'subprocess.call': {
                'severity': Severity.MEDIUM,
                'category': 'command_injection',
                'description': '使用subprocess.call，需检查是否使用了shell=True',
                'remediation': '确保shell=False或正确转义参数',
                'cwe': 'CWE-78'
            },
            'subprocess.run': {
                'severity': Severity.INFO,
                'category': 'command_injection',
                'description': '使用subprocess.run，需检查是否安全使用',
                'remediation': '确保shell=False或正确转义参数',
                'cwe': 'CWE-78'
            },
            'subprocess.Popen': {
                'severity': Severity.MEDIUM,
                'category': 'command_injection',
                'description': '使用subprocess.Popen，需检查安全问题',
                'remediation': '确保shell=False或正确转义参数',
                'cwe': 'CWE-78'
            },
            'pickle.load': {
                'severity': Severity.CRITICAL,
                'category': 'unsafe_deserialization',
                'description': '使用pickle.load()反序列化不可信数据，可能导致任意代码执行',
                'remediation': '使用更安全的序列化格式如JSON，或对输入进行严格验证',
                'cwe': 'CWE-502'
            },
            'pickle.loads': {
                'severity': Severity.CRITICAL,
                'category': 'unsafe_deserialization',
                'description': '使用pickle.loads()反序列化不可信数据',
                'remediation': '使用更安全的序列化格式如JSON',
                'cwe': 'CWE-502'
            },
            'yaml.load': {
                'severity': Severity.HIGH,
                'category': 'unsafe_deserialization',
                'description': '使用yaml.load()可能执行任意代码',
                'remediation': '使用yaml.safe_load()替代',
                'cwe': 'CWE-502'
            },
            'xml.etree.ElementTree.fromstring': {
                'severity': Severity.MEDIUM,
                'category': 'xml_external_entity',
                'description': '使用不安全的XML解析，可能存在XXE攻击风险',
                'remediation': '使用defusedxml替代标准XML解析器',
                'cwe': 'CWE-611'
            },
            'random.random': {
                'severity': Severity.MEDIUM,
                'category': 'insecure_randomness',
                'description': '使用伪随机数生成器，不适合安全敏感场景',
                'remediation': '使用secrets模块替代，特别是用于密码或tokens',
                'cwe': 'CWE-330'
            },
            'random.randint': {
                'severity': Severity.MEDIUM,
                'category': 'insecure_randomness',
                'description': '使用伪随机数生成器',
                'remediation': '使用secrets模块',
                'cwe': 'CWE-330'
            },
            'hashlib.md5': {
                'severity': Severity.HIGH,
                'category': 'weak_cryptography',
                'description': '使用MD5哈希算法，存在碰撞攻击风险',
                'remediation': '使用SHA-256或更强的哈希算法',
                'cwe': 'CWE-327'
            },
            'hashlib.sha1': {
                'severity': Severity.MEDIUM,
                'category': 'weak_cryptography',
                'description': '使用SHA-1哈希算法，存在碰撞攻击风险',
                'remediation': '使用SHA-256或更强的哈希算法',
                'cwe': 'CWE-327'
            },
            'tempfile.mktemp': {
                'severity': Severity.HIGH,
                'category': 'insecure_file_permissions',
                'description': '使用mktemp()创建临时文件，存在竞态条件风险',
                'remediation': '使用tempfile.NamedTemporaryFile()或mkstemp()',
                'cwe': 'CWE-377'
            }
        }
        
        self._insecure_modules = {
            'pickle': '使用pickle模块可能存在反序列化安全问题',
            'marshal': '使用marshal模块可能存在反序列化安全问题',
            'subprocess': '使用subprocess模块需谨慎，避免shell注入',
            'os': '使用os模块执行系统命令时需注意安全',
            'ctypes': '使用ctypes可能绕过Python的安全机制'
        }
    
    def _add_vulnerability(
        self,
        severity: Severity,
        category: str,
        description: str,
        line_number: int,
        column: int = 0,
        remediation: str = '',
        cwe: Optional[str] = None,
        confidence: float = 1.0
    ):
        code_snippet = ''
        if 0 <= line_number - 1 < len(self.lines):
            code_snippet = self.lines[line_number - 1].strip()
        
        vuln = Vulnerability(
            severity=severity,
            category=category,
            description=description,
            file_path=self.file_path,
            line_number=line_number,
            column=column,
            code_snippet=code_snippet,
            remediation=remediation,
            confidence=confidence,
            cwe_reference=cwe
        )
        self.vulnerabilities.append(vuln)
    
    def _is_dangerous_function(self, func_name: str) -> Optional[Dict[str, Any]]:
        if func_name in self._dangerous_functions:
            return self._dangerous_functions[func_name]
        
        for dangerous_name in self._dangerous_functions:
            if func_name.endswith('.' + dangerous_name) or dangerous_name in func_name:
                return self._dangerous_functions[dangerous_name]
        
        return None
    
    def _check_hardcoded_secrets(self, node: Any) -> None:
        if 'hardcoded_secrets' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id.lower()
                    if isinstance(node.value, ast.Constant):
                        value_str = str(node.value.value)
                        if (var_name in ['password', 'passwd', 'pwd', 'secret', 
                                        'api_key', 'apikey', 'token', 'auth',
                                        'private_key', 'privatekey'] and len(value_str) > 4):
                            self._add_vulnerability(
                                severity=Severity.HIGH,
                                category='hardcoded_secrets',
                                description=f'发现硬编码的敏感数据: {var_name}',
                                line_number=node.lineno,
                                column=node.col_offset,
                                remediation='将敏感数据移至环境变量或安全配置文件',
                                cwe='CWE-798'
                            )
        
        if isinstance(node, ast.Constant):
            value = node.value
            if isinstance(value, str):
                if len(value) > 20 and re.match(r'^[a-zA-Z0-9+/=]+$', value):
                    if 'password' in value.lower() or 'secret' in value.lower():
                        pass
        
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value
            if re.match(r'^sk-[a-zA-Z0-9]{20,}$', value):
                self._add_vulnerability(
                    severity=Severity.CRITICAL,
                    category='hardcoded_secrets',
                    description='发现硬编码的API密钥格式',
                    line_number=node.lineno,
                    column=node.col_offset,
                    remediation='将API密钥移至环境变量',
                    cwe='CWE-798'
                )
    
    def _check_command_injection(self, node: Any) -> None:
        if 'command_injection' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            
            danger_info = self._is_dangerous_function(func_name)
            if danger_info:
                has_user_input = self._has_user_input_args(node.args)
                confidence = 0.9 if has_user_input else 0.5
                
                self._add_vulnerability(
                    severity=danger_info['severity'],
                    category=danger_info['category'],
                    description=danger_info['description'],
                    line_number=node.lineno,
                    column=node.col_offset,
                    remediation=danger_info['remediation'],
                    cwe=danger_info['cwe'],
                    confidence=confidence
                )
            
            if func_name in ['subprocess.call', 'subprocess.run', 'subprocess.Popen']:
                for keyword in node.keywords:
                    if keyword.arg == 'shell' and isinstance(keyword.value, ast.Constant):
                        if keyword.value.value is True:
                            self._add_vulnerability(
                                severity=Severity.CRITICAL,
                                category='command_injection',
                                description='使用shell=True可能导致命令注入',
                                line_number=node.lineno,
                                column=node.col_offset,
                                remediation='设置shell=False并使用列表参数',
                                cwe='CWE-78'
                            )
    
    def _check_sql_injection(self, node: Any) -> None:
        if 'sql_injection' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Add, ast.Mod)):
                if isinstance(node.left, ast.Constant):
                    left_val = str(node.left.value).upper()
                    sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 
                                   'ALTER', 'CREATE', 'EXEC', 'UNION']
                    for keyword in sql_keywords:
                        if left_val.startswith(keyword + ' '):
                            self._add_vulnerability(
                                severity=Severity.HIGH,
                                category='sql_injection',
                                description='发现SQL字符串拼接，可能存在SQL注入风险',
                                line_number=node.lineno,
                                column=node.col_offset,
                                remediation='使用参数化查询或ORM替代字符串拼接',
                                cwe='CWE-89'
                            )
                            break
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            sql_methods = ['execute', 'executemany', 'cursor']
            for method in sql_methods:
                if method in func_name.lower():
                    if node.args:
                        first_arg = node.args[0]
                        if isinstance(first_arg, ast.BinOp):
                            self._add_vulnerability(
                                severity=Severity.HIGH,
                                category='sql_injection',
                                description='SQL查询使用字符串拼接，存在注入风险',
                                line_number=node.lineno,
                                column=node.col_offset,
                                remediation='使用参数化查询',
                                cwe='CWE-89'
                            )
                        elif isinstance(first_arg, ast.FormattedValue):
                            self._add_vulnerability(
                                severity=Severity.HIGH,
                                category='sql_injection',
                                description='SQL查询使用f-string格式化，存在注入风险',
                                line_number=node.lineno,
                                column=node.col_offset,
                                remediation='使用参数化查询',
                                cwe='CWE-89'
                            )
    
    def _check_unsafe_deserialization(self, node: Any) -> None:
        if 'unsafe_deserialization' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            
            dangerous_deserializers = [
                'pickle.load', 'pickle.loads', 'pickle.Unpickler',
                'yaml.load', 'marshal.load', 'marshal.loads'
            ]
            
            for dangerous in dangerous_deserializers:
                if dangerous in func_name:
                    self._add_vulnerability(
                        severity=Severity.CRITICAL,
                        category='unsafe_deserialization',
                        description=f'使用不安全的反序列化函数: {func_name}',
                        line_number=node.lineno,
                        column=node.col_offset,
                        remediation='使用更安全的序列化格式如JSON，或对输入进行严格验证',
                        cwe='CWE-502'
                    )
    
    def _check_weak_cryptography(self, node: Any) -> None:
        if 'weak_cryptography' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            
            weak_algo_functions = [
                'hashlib.md5', 'hashlib.sha1', 
                'cryptodome.cipher.des', 'cryptodome.cipher.rc4'
            ]
            
            for weak in weak_algo_functions:
                if weak.lower() in func_name.lower():
                    self._add_vulnerability(
                        severity=Severity.HIGH,
                        category='weak_cryptography',
                        description=f'使用弱密码算法: {func_name}',
                        line_number=node.lineno,
                        column=node.col_offset,
                        remediation='使用更强的加密算法如SHA-256或AES-256',
                        cwe='CWE-327'
                    )
    
    def _check_insecure_randomness(self, node: Any) -> None:
        if 'insecure_randomness' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            
            insecure_random = [
                'random.random', 'random.randint', 'random.randrange',
                'random.choice', 'random.shuffle', 'random.sample'
            ]
            
            for insecure in insecure_random:
                if insecure in func_name:
                    self._add_vulnerability(
                        severity=Severity.MEDIUM,
                        category='insecure_randomness',
                        description=f'使用伪随机数生成器: {func_name}',
                        line_number=node.lineno,
                        column=node.col_offset,
                        remediation='对于安全敏感场景使用secrets模块',
                        cwe='CWE-330',
                        confidence=0.7
                    )
    
    def _check_insecure_file_permissions(self, node: Any) -> None:
        if 'insecure_file_permissions' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            
            if 'os.chmod' in func_name:
                if node.args and len(node.args) >= 2:
                    mode_arg = node.args[1]
                    if isinstance(mode_arg, ast.Constant):
                        mode_val = mode_arg.value
                        if isinstance(mode_val, int):
                            if mode_val & 0o007:
                                self._add_vulnerability(
                                    severity=Severity.MEDIUM,
                                    category='insecure_file_permissions',
                                    description=f'文件权限设置为其他用户可写: {oct(mode_val)}',
                                    line_number=node.lineno,
                                    column=node.col_offset,
                                    remediation='使用更严格的文件权限，如0o600或0o700',
                                    cwe='CWE-732'
                                )
            
            if 'tempfile.mktemp' in func_name:
                self._add_vulnerability(
                    severity=Severity.HIGH,
                    category='insecure_file_permissions',
                    description='使用不安全的临时文件创建函数mktemp()',
                    line_number=node.lineno,
                    column=node.col_offset,
                    remediation='使用tempfile.NamedTemporaryFile()或mkstemp()',
                    cwe='CWE-377'
                )
    
    def _get_func_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return f"{self._get_func_name(node.value)}.{node.attr}"
        elif isinstance(node, ast.Call):
            return self._get_func_name(node.func)
        return str(node)
    
    def _has_user_input_args(self, args: List[ast.AST]) -> bool:
        for arg in args:
            if self._is_user_input_source(arg):
                return True
        return False
    
    def _is_user_input_source(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            var_name = node.id
            if var_name in self.current_scope_vars:
                return True
            if var_name in ['request', 'form', 'args', 'input', 'user_input']:
                return True
        
        if isinstance(node, ast.Attribute):
            attr_name = self._get_func_name(node)
            user_input_attrs = [
                '.get', '.text', '.content', '.json', 
                'request.', 'form.', 'args.', 'input.'
            ]
            for attr in user_input_attrs:
                if attr in attr_name:
                    return True
        
        if isinstance(node, ast.Subscript):
            return True
        
        if isinstance(node, ast.BinOp) or isinstance(node, ast.JoinedStr):
            return True
        
        return False
    
    def _check_xss(self, node: Any) -> None:
        if 'xss_vulnerabilities' not in self.enabled_checks:
            return
        
        if isinstance(node, ast.Call):
            func_name = self._get_func_name(node.func)
            
            xss_risky = [
                'render_template_string', 'markup', 'Markup',
                'safe', 'escape'
            ]
            
            for risky in xss_risky:
                if risky in func_name:
                    has_user_input = self._has_user_input_args(node.args)
                    if has_user_input or 'render_template_string' in func_name:
                        self._add_vulnerability(
                            severity=Severity.MEDIUM,
                            category='xss_vulnerabilities',
                            description=f'潜在的XSS风险: {func_name}',
                            line_number=node.lineno,
                            column=node.col_offset,
                            remediation='确保用户输入被正确转义，使用模板系统的自动转义功能',
                            cwe='CWE-79',
                            confidence=0.6
                        )
    
    def visit(self, node: ast.AST) -> Any:
        self.statistics['total_nodes'] += 1
        return super().visit(node)
    
    def visit_Import(self, node: ast.Import) -> Any:
        for alias in node.names:
            self.imports.add(alias.name)
            self.statistics['imports'] += 1
            
            if alias.name in self._insecure_modules:
                self._add_vulnerability(
                    severity=Severity.INFO,
                    category='insecure_module_import',
                    description=f'导入了潜在危险的模块: {alias.name}',
                    line_number=node.lineno,
                    column=node.col_offset,
                    remediation=self._insecure_modules[alias.name],
                    confidence=0.3
                )
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom) -> Any:
        if node.module:
            self.imports.add(node.module)
            self.statistics['imports'] += 1
            
            if node.module in self._insecure_modules:
                self._add_vulnerability(
                    severity=Severity.INFO,
                    category='insecure_module_import',
                    description=f'从潜在危险模块导入: {node.module}',
                    line_number=node.lineno,
                    column=node.col_offset,
                    remediation=self._insecure_modules[node.module],
                    confidence=0.3
                )
        self.generic_visit(node)
    
    def visit_FunctionDef(self, node: ast.FunctionDef) -> Any:
        self.defined_functions.add(node.name)
        self.statistics['function_definitions'] += 1
        self.current_function = node.name
        
        self.function_parameters[node.name] = [arg.arg for arg in node.args.args]
        
        for param in self.function_parameters[node.name]:
            self.current_scope_vars.add(param)
        
        self.generic_visit(node)
        
        for param in self.function_parameters[node.name]:
            self.current_scope_vars.discard(param)
        self.current_function = None
    
    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> Any:
        return self.visit_FunctionDef(node)
    
    def visit_ClassDef(self, node: ast.ClassDef) -> Any:
        self.statistics['class_definitions'] += 1
        self.generic_visit(node)
    
    def visit_Assign(self, node: ast.Assign) -> Any:
        self.statistics['assignments'] += 1
        self._check_hardcoded_secrets(node)
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call) -> Any:
        self.statistics['calls'] += 1
        self._check_command_injection(node)
        self._check_sql_injection(node)
        self._check_unsafe_deserialization(node)
        self._check_weak_cryptography(node)
        self._check_insecure_randomness(node)
        self._check_insecure_file_permissions(node)
        self._check_xss(node)
        self.generic_visit(node)
    
    def visit_Constant(self, node: ast.Constant) -> Any:
        self._check_hardcoded_secrets(node)
        self.generic_visit(node)


class SecurityScanner:
    
    def __init__(self, config=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        self.security_config = config.security
    
    def scan_file(self, file_path: str) -> ScanResult:
        import time
        start_time = time.time()
        
        file_path = Path(file_path)
        if not file_path.exists():
            return ScanResult(
                file_path=str(file_path),
                vulnerabilities=[],
                statistics={'error': 'File not found'}
            )
        
        if self._should_skip(file_path):
            return ScanResult(
                file_path=str(file_path),
                vulnerabilities=[],
                statistics={'skipped': True}
            )
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            tree = ast.parse(source_code)
            
            visitor = SecurityVisitor(
                str(file_path),
                source_code,
                self.security_config.enabled_checks
            )
            visitor.visit(tree)
            
            scan_time = (time.time() - start_time) * 1000
            
            return ScanResult(
                file_path=str(file_path),
                vulnerabilities=visitor.vulnerabilities,
                statistics=visitor.statistics,
                scan_time_ms=scan_time
            )
            
        except SyntaxError as e:
            return ScanResult(
                file_path=str(file_path),
                vulnerabilities=[Vulnerability(
                    severity=Severity.INFO,
                    category='parse_error',
                    description=f'无法解析文件: {str(e)}',
                    file_path=str(file_path),
                    line_number=e.lineno or 1,
                    confidence=1.0
                )],
                statistics={'parse_error': str(e)}
            )
        except Exception as e:
            return ScanResult(
                file_path=str(file_path),
                vulnerabilities=[Vulnerability(
                    severity=Severity.INFO,
                    category='scan_error',
                    description=f'扫描出错: {str(e)}',
                    file_path=str(file_path),
                    line_number=1,
                    confidence=1.0
                )],
                statistics={'scan_error': str(e)}
            )
    
    def scan_directory(self, directory_path: str, recursive: bool = True) -> List[ScanResult]:
        directory_path = Path(directory_path)
        results = []
        
        if not directory_path.is_dir():
            return [self.scan_file(str(directory_path))]
        
        for root, dirs, files in os.walk(str(directory_path)):
            dirs_to_remove = []
            for d in dirs:
                if self._should_skip_dir(d):
                    dirs_to_remove.append(d)
            for d in dirs_to_remove:
                dirs.remove(d)
            
            for file in files:
                if file.endswith('.py') and not self._should_skip_file(file):
                    file_path = Path(root) / file
                    result = self.scan_file(str(file_path))
                    results.append(result)
            
            if not recursive:
                break
        
        return results
    
    def _should_skip(self, file_path: Path) -> bool:
        for pattern in self.security_config.excluded_files:
            if fnmatch.fnmatch(file_path.name, pattern):
                return True
        
        for part in file_path.parts:
            if part in self.security_config.excluded_dirs:
                return True
        
        return False
    
    def _should_skip_dir(self, dir_name: str) -> bool:
        return dir_name in self.security_config.excluded_dirs
    
    def _should_skip_file(self, file_name: str) -> bool:
        for pattern in self.security_config.excluded_files:
            if fnmatch.fnmatch(file_name, pattern):
                return True
        return False


def aggregate_results(results: List[ScanResult]) -> Dict[str, Any]:
    vulnerabilities = []
    severity_counts = defaultdict(int)
    category_counts = defaultdict(int)
    
    for result in results:
        for vuln in result.vulnerabilities:
            vulnerabilities.append(vuln)
            severity_counts[vuln.severity.value] += 1
            category_counts[vuln.category] += 1
    
    return {
        'total_files_scanned': len(results),
        'total_vulnerabilities': len(vulnerabilities),
        'severity_breakdown': dict(severity_counts),
        'category_breakdown': dict(category_counts),
        'vulnerabilities': [v.to_dict() for v in vulnerabilities]
    }
