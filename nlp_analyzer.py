"""
PyEcoGuard - Python生态智能卫士
NLP业务意图分析模块
使用深度学习NLP模型理解代码的业务意图，识别潜在的恶意行为
"""

import re
import ast
import math
import threading
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple, Set
from dataclasses import dataclass, field
from collections import defaultdict, Counter
from enum import Enum


class IntentCategory(Enum):
    DATA_PROCESSING = 'data_processing'
    NETWORK_COMMUNICATION = 'network_communication'
    FILE_OPERATIONS = 'file_operations'
    CRYPTOGRAPHIC_OPERATIONS = 'cryptographic_operations'
    SYSTEM_CALLS = 'system_calls'
    MALICIOUS_BEHAVIOR = 'malicious_behavior'
    NORMAL_DEVELOPMENT = 'normal_development'
    UNKNOWN = 'unknown'


class RiskLevel(Enum):
    SAFE = 'safe'
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'


@dataclass
class IntentResult:
    file_path: str
    primary_intent: IntentCategory
    confidence: float
    all_intents: Dict[IntentCategory, float]
    code_features: Dict[str, Any]
    risk_assessment: RiskLevel
    suspicious_patterns: List[str]
    explanation: str
    malicious_indicators: List[Dict[str, Any]] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'file_path': self.file_path,
            'primary_intent': self.primary_intent.value,
            'confidence': self.confidence,
            'all_intents': {k.value: v for k, v in self.all_intents.items()},
            'code_features': self.code_features,
            'risk_assessment': self.risk_assessment.value,
            'suspicious_patterns': self.suspicious_patterns,
            'explanation': self.explanation,
            'malicious_indicators': self.malicious_indicators
        }


class IntentAnalyzer:
    
    def __init__(self, config=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        self.nlp_config = config.nlp
        self._model_loaded = False
        self._model_lock = threading.Lock()
        
        self._malicious_patterns = {
            'reverse_shell': re.compile(
                r'(?:socket|subprocess|os\.system).*(?:connect|shell|bash|cmd)',
                re.IGNORECASE
            ),
            'data_exfiltration': re.compile(
                r'(?:requests|urllib|http).*(?:post|get).*(?:password|secret|token|key)',
                re.IGNORECASE
            ),
            'crypto_miner': re.compile(
                r'(?:miner|hashrate|cryptonight|monero|bitcoin|stratum)',
                re.IGNORECASE
            ),
            'privilege_escalation': re.compile(
                r'(?:sudo|chmod\s+777|chown\s+root|setuid|setgid|os\.setuid)',
                re.IGNORECASE
            ),
            'keylogger': re.compile(
                r'(?:keyboard|keylog|on_press|listen|hook|GetAsyncKeyState)',
                re.IGNORECASE
            ),
            'screen_capture': re.compile(
                r'(?:screenshot|screen.*capture|PIL.*ImageGrab|pyautogui)',
                re.IGNORECASE
            ),
            'persistence': re.compile(
                r'(?:registry|Startup|runonce|schtasks|crontab|@reboot)',
                re.IGNORECASE
            ),
            'anti_analysis': re.compile(
                r'(?:vmdetect|virtualbox|vmware|debugger|is_debugger_present)',
                re.IGNORECASE
            ),
            'file_encryption': re.compile(
                r'(?:encrypt.*file|file.*encrypt|ransom|decrypt.*key)',
                re.IGNORECASE
            ),
            'network_scan': re.compile(
                r'(?:nmap|port.*scan|scan.*port|socket.*connect.*range)',
                re.IGNORECASE
            )
        }
        
        self._intent_keywords = {
            IntentCategory.NETWORK_COMMUNICATION: {
                'socket', 'requests', 'urllib', 'http.client', 'aiohttp',
                'httpx', 'websocket', 'ftp', 'smtp', 'imap', 'pop3',
                'connect', 'get', 'post', 'put', 'delete', 'send', 'recv',
                'bind', 'listen', 'accept', 'urlopen', 'Session', 'Client'
            },
            IntentCategory.FILE_OPERATIONS: {
                'open', 'close', 'read', 'write', 'readlines', 'writelines',
                'os.path', 'shutil', 'glob', 'pathlib', 'Path',
                'mkdir', 'rmdir', 'remove', 'unlink', 'rename', 'copy', 'move',
                'chmod', 'chown', 'stat', 'exists', 'isfile', 'isdir',
                'tempfile', 'csv', 'json', 'pickle', 'yaml', 'xml'
            },
            IntentCategory.CRYPTOGRAPHIC_OPERATIONS: {
                'hashlib', 'hmac', 'cryptography', 'pycryptodome', 'Crypto',
                'aes', 'rsa', 'sha256', 'sha512', 'md5', 'sha1',
                'encrypt', 'decrypt', 'cipher', 'signature', 'verify',
                'key', 'iv', 'nonce', 'salt', 'pbkdf2', 'bcrypt', 'scrypt',
                ' Fernet', 'jwt', 'token', 'certificate', 'ssl', 'tls'
            },
            IntentCategory.SYSTEM_CALLS: {
                'os.system', 'subprocess', 'os.exec', 'os.spawn',
                'ctypes', 'ctypes.windll', 'ctypes.cdll',
                'os.fork', 'os.kill', 'os.killpg', 'signal',
                'sys', 'sys.exit', 'os._exit', 'atexit',
                'threading', 'multiprocessing', 'concurrent',
                'os.getenv', 'os.environ', 'os.putenv',
                'platform', 'socket.gethostname', 'getpass', 'pwd', 'grp'
            },
            IntentCategory.DATA_PROCESSING: {
                'pandas', 'numpy', 'scipy', 'sklearn', 'tensorflow', 'torch',
                'DataFrame', 'Series', 'array', 'ndarray',
                'map', 'reduce', 'filter', 'lambda', 'comprehension',
                'json.loads', 'json.dumps', 'csv.reader', 'csv.writer',
                're', 'regex', 'pattern', 'match', 'search', 'findall',
                'datetime', 'time', 'date', 'timedelta',
                'math', 'statistics', 'random', 'secrets',
                'collections', 'itertools', 'functools', 'operator'
            },
            IntentCategory.MALICIOUS_BEHAVIOR: {
                'eval', 'exec', 'compile', '__import__', 'execfile',
                'globals', 'locals', 'vars', 'dir', 'getattr', 'setattr',
                'delattr', 'hasattr', '__import__', 'importlib',
                'subprocess.Popen', 'subprocess.call', 'subprocess.run',
                'os.popen', 'os.system', 'os.spawn', 'os.exec',
                'ctypes', 'ctypes.CDLL', 'ctypes.WinDLL', 'ctypes.windll',
                'pickle.load', 'pickle.loads', 'pickle.Unpickler',
                'marshal.load', 'marshal.loads',
                '__builtins__', '__dict__', '__class__', '__bases__',
                '__mro__', '__subclasses__', '__globals__', '__code__',
                'base64.b64decode', 'codecs.decode', 'binascii.unhexlify',
                'rot13', 'base64', 'hex', 'bytearray', 'bytes'
            }
        }
        
        self._suspicious_imports = {
            'ctypes': '使用ctypes可绕过Python安全机制直接调用系统API',
            'ctypes.windll': 'Windows DLL注入风险',
            'ctypes.cdll': 'Linux/Unix共享库调用风险',
            'win32api': 'Windows系统底层API访问',
            'win32con': 'Windows常量定义',
            'win32gui': 'Windows GUI操作',
            'win32process': 'Windows进程操作',
            '_winreg': 'Windows注册表操作',
            'winreg': 'Windows注册表操作',
            'pyHook': '全局钩子用于键盘记录',
            'pywin32': 'Windows系统扩展',
            'pynput': '输入设备监控',
            'keyboard': '键盘监控',
            'mouse': '鼠标监控',
            'pyautogui': 'GUI自动化，可能用于屏幕捕获',
            'Pillow': '图像处理，可能用于屏幕捕获',
            'PIL': '图像处理，可能用于屏幕捕获',
            'scapy': '网络包操作',
            'nmap': '网络扫描',
            'paramiko': 'SSH连接',
            'ftplib': 'FTP操作',
            'smtplib': '邮件发送',
            'telepot': 'Telegram bot API',
            'python-telegram-bot': 'Telegram bot API',
            'discord.py': 'Discord bot API',
            'slackclient': 'Slack API',
            'requests': '网络请求，可能用于数据外泄',
            'urllib3': '网络请求库'
        }
        
        self._suspicious_function_combinations = [
            (['socket', 'connect', 'subprocess'], '反向Shell模式'),
            (['requests', 'get', 'os.system'], '远程代码执行模式'),
            (['base64.b64decode', 'exec'], '混淆代码执行'),
            (['base64.b64decode', 'eval'], '混淆代码执行'),
            (['pickle.load', 'requests'], '远程反序列化攻击'),
            (['ctypes.windll', 'OpenProcess'], '进程注入'),
            (['GetAsyncKeyState', 'while True'], '键盘记录'),
            (['os.environ', 'requests.post'], '环境变量外泄'),
            (['__import__', 'getattr'], '动态导入执行'),
            (['__builtins__', 'eval'], '内置函数滥用'),
            (['globals', 'update'], '全局命名空间污染'),
            (['__subclasses__', '__init__'], 'Python类继承攻击')
        ]
        
        self._model = None
        self._tokenizer = None
    
    def _load_transformers_model(self) -> bool:
        if self._model_loaded:
            return True
        
        with self._model_lock:
            if self._model_loaded:
                return True
            
            try:
                from transformers import AutoTokenizer, AutoModelForSequenceClassification
                import torch
                
                model_name = self.nlp_config.model_name
                
                cache_dir = self.nlp_config.cache_dir
                
                self._tokenizer = AutoTokenizer.from_pretrained(
                    model_name,
                    cache_dir=cache_dir
                )
                self._model = AutoModelForSequenceClassification.from_pretrained(
                    model_name,
                    cache_dir=cache_dir
                )
                
                if self.nlp_config.use_gpu and torch.cuda.is_available():
                    self._model = self._model.to('cuda')
                
                self._model.eval()
                self._model_loaded = True
                return True
                
            except ImportError:
                return False
            except Exception:
                return False
    
    def analyze_file(self, file_path: str) -> IntentResult:
        file_path = Path(file_path)
        
        if not file_path.exists():
            return IntentResult(
                file_path=str(file_path),
                primary_intent=IntentCategory.UNKNOWN,
                confidence=0.0,
                all_intents={},
                code_features={},
                risk_assessment=RiskLevel.SAFE,
                suspicious_patterns=[],
                explanation='文件不存在'
            )
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
        except Exception:
            return IntentResult(
                file_path=str(file_path),
                primary_intent=IntentCategory.UNKNOWN,
                confidence=0.0,
                all_intents={},
                code_features={},
                risk_assessment=RiskLevel.SAFE,
                suspicious_patterns=[],
                explanation='无法读取文件'
            )
        
        return self.analyze_code(source_code, str(file_path))
    
    def analyze_code(self, source_code: str, file_path: str = '<string>') -> IntentResult:
        code_features = self._extract_code_features(source_code)
        intent_scores = self._calculate_intent_scores(code_features)
        suspicious_patterns = self._find_suspicious_patterns(source_code, code_features)
        malicious_indicators = self._detect_malicious_indicators(source_code, code_features)
        
        nlp_analysis = {}
        if self._load_transformers_model():
            nlp_analysis = self._analyze_with_transformers(source_code)
        
        primary_intent, confidence = self._determine_primary_intent(
            intent_scores, nlp_analysis, malicious_indicators
        )
        
        risk_assessment = self._assess_risk(
            primary_intent, confidence, suspicious_patterns, malicious_indicators
        )
        
        explanation = self._generate_explanation(
            primary_intent, confidence, risk_assessment, suspicious_patterns, malicious_indicators
        )
        
        return IntentResult(
            file_path=file_path,
            primary_intent=primary_intent,
            confidence=confidence,
            all_intents=intent_scores,
            code_features=code_features,
            risk_assessment=risk_assessment,
            suspicious_patterns=suspicious_patterns,
            explanation=explanation,
            malicious_indicators=malicious_indicators
        )
    
    def _extract_code_features(self, source_code: str) -> Dict[str, Any]:
        features = {
            'total_lines': len(source_code.split('\n')),
            'total_chars': len(source_code),
            'imports': set(),
            'import_from': set(),
            'function_calls': set(),
            'defined_functions': set(),
            'defined_classes': set(),
            'string_literals': [],
            'comments': [],
            'has_obfuscation': False,
            'obfuscation_score': 0.0,
            'control_flow_complexity': 0,
            'ast_features': {}
        }
        
        lines = source_code.split('\n')
        comment_pattern = re.compile(r'#.*$')
        docstring_pattern = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'')
        
        for line in lines:
            match = comment_pattern.search(line)
            if match:
                features['comments'].append(match.group(0))
        
        docstrings = docstring_pattern.findall(source_code)
        features['docstrings'] = docstrings
        
        try:
            tree = ast.parse(source_code)
            
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        features['imports'].add(alias.name)
                
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        features['import_from'].add(node.module)
                    for alias in node.names:
                        features['function_calls'].add(alias.name)
                
                elif isinstance(node, ast.FunctionDef):
                    features['defined_functions'].add(node.name)
                    features['control_flow_complexity'] += 1
                
                elif isinstance(node, ast.AsyncFunctionDef):
                    features['defined_functions'].add(node.name)
                    features['control_flow_complexity'] += 1
                
                elif isinstance(node, ast.ClassDef):
                    features['defined_classes'].add(node.name)
                
                elif isinstance(node, ast.Call):
                    func_name = self._get_func_name(node.func)
                    features['function_calls'].add(func_name)
                
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    features['string_literals'].append(node.value)
                
                elif isinstance(node, (ast.If, ast.For, ast.While, ast.Try)):
                    features['control_flow_complexity'] += 1
                
                elif isinstance(node, (ast.And, ast.Or)):
                    features['control_flow_complexity'] += 0.5
            
            features['ast_features'] = {
                'num_functions': len(features['defined_functions']),
                'num_classes': len(features['defined_classes']),
                'num_imports': len(features['imports']) + len(features['import_from']),
                'num_calls': len(features['function_calls']),
                'num_strings': len(features['string_literals'])
            }
            
        except SyntaxError:
            pass
        
        obfuscation_score = 0.0
        
        suspicious_imports_count = sum(
            1 for imp in features['imports']
            if any(suspicious in imp for suspicious in self._suspicious_imports)
        )
        if suspicious_imports_count > 0:
            obfuscation_score += suspicious_imports_count * 0.15
        
        eval_exec_count = sum(
            1 for call in features['function_calls']
            if call in ['eval', 'exec', 'compile', '__import__']
            or any(x in call for x in ['pickle.load', 'marshal.load'])
        )
        if eval_exec_count > 0:
            obfuscation_score += eval_exec_count * 0.25
        
        base64_count = sum(
            1 for call in features['function_calls']
            if 'base64' in call.lower() or 'b64' in call.lower()
        )
        if base64_count > 0:
            obfuscation_score += base64_count * 0.2
        
        hex_strings = [
            s for s in features['string_literals']
            if re.match(r'^[0-9a-fA-F]+$', s) and len(s) >= 10
        ]
        if hex_strings:
            obfuscation_score += len(hex_strings) * 0.15
        
        long_strings = [
            s for s in features['string_literals']
            if len(s) > 200
        ]
        if long_strings:
            obfuscation_score += len(long_strings) * 0.1
        
        for s in features['string_literals']:
            if re.search(r'(?:\\x[0-9a-fA-F]{2}){5,}', s):
                obfuscation_score += 0.3
                break
        
        for s in features['string_literals']:
            if self._looks_like_encoded_data(s):
                obfuscation_score += 0.2
        
        features['obfuscation_score'] = min(obfuscation_score, 1.0)
        features['has_obfuscation'] = obfuscation_score > 0.3
        
        return features
    
    def _looks_like_encoded_data(self, s: str) -> bool:
        if len(s) < 8:
            return False
        
        import base64
        try:
            decoded = base64.b64decode(s)
            if len(decoded) > 0:
                try:
                    decoded.decode('utf-8')
                except UnicodeDecodeError:
                    if all(32 <= b < 127 or b in (9, 10, 13) for b in decoded):
                        pass
                    else:
                        return True
        except Exception:
            pass
        
        if re.match(r'^[A-Za-z0-9+/=]+$', s) and len(s) % 4 == 0:
            if len(s) > 12:
                return True
        
        return False
    
    def _get_func_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return f"{self._get_func_name(node.value)}.{node.attr}"
        elif isinstance(node, ast.Call):
            return self._get_func_name(node.func)
        elif isinstance(node, ast.Subscript):
            return self._get_func_name(node.value)
        return str(node)
    
    def _calculate_intent_scores(self, code_features: Dict[str, Any]) -> Dict[IntentCategory, float]:
        scores = {intent: 0.0 for intent in IntentCategory}
        
        all_symbols = set()
        all_symbols.update(code_features.get('imports', set()))
        all_symbols.update(code_features.get('import_from', set()))
        all_symbols.update(code_features.get('function_calls', set()))
        
        for intent, keywords in self._intent_keywords.items():
            matched_count = 0
            for keyword in keywords:
                for symbol in all_symbols:
                    if keyword in symbol or symbol in keyword:
                        matched_count += 1
                        break
            
            if len(keywords) > 0:
                score = matched_count / len(keywords)
                scores[intent] = min(score * 1.5, 1.0)
        
        if IntentCategory.NETWORK_COMMUNICATION in scores:
            for call in code_features.get('function_calls', set()):
                if any(x in call.lower() for x in ['socket', 'request', 'http', 'url', 'connect', 'send', 'recv']):
                    scores[IntentCategory.NETWORK_COMMUNICATION] += 0.1
        
        if IntentCategory.FILE_OPERATIONS in scores:
            for call in code_features.get('function_calls', set()):
                if any(x in call.lower() for x in ['open', 'read', 'write', 'file', 'mkdir', 'rmdir', 'copy', 'move']):
                    scores[IntentCategory.FILE_OPERATIONS] += 0.1
        
        if IntentCategory.SYSTEM_CALLS in scores:
            for call in code_features.get('function_calls', set()):
                if any(x in call.lower() for x in ['os.', 'subprocess', 'system', 'exec', 'ctypes']):
                    scores[IntentCategory.SYSTEM_CALLS] += 0.1
        
        if IntentCategory.CRYPTOGRAPHIC_OPERATIONS in scores:
            for call in code_features.get('function_calls', set()):
                if any(x in call.lower() for x in ['crypt', 'hash', 'encrypt', 'decrypt', 'cipher', 'aes', 'rsa', 'sha']):
                    scores[IntentCategory.CRYPTOGRAPHIC_OPERATIONS] += 0.1
        
        if IntentCategory.MALICIOUS_BEHAVIOR in scores:
            scores[IntentCategory.MALICIOUS_BEHAVIOR] += code_features.get('obfuscation_score', 0) * 0.5
            
            for call in code_features.get('function_calls', set()):
                if call in ['eval', 'exec', '__import__']:
                    scores[IntentCategory.MALICIOUS_BEHAVIOR] += 0.2
                elif any(x in call for x in ['pickle.load', 'marshal.load']):
                    scores[IntentCategory.MALICIOUS_BEHAVIOR] += 0.25
        
        normal_score = 1.0
        for intent, score in scores.items():
            if intent != IntentCategory.NORMAL_DEVELOPMENT and intent != IntentCategory.UNKNOWN:
                normal_score -= score * 0.3
        scores[IntentCategory.NORMAL_DEVELOPMENT] = max(normal_score, 0.0)
        
        total = sum(scores.values())
        if total > 0:
            scores = {k: v / total for k, v in scores.items()}
        
        return scores
    
    def _find_suspicious_patterns(self, source_code: str, code_features: Dict[str, Any]) -> List[str]:
        patterns = []
        
        for pattern_name, pattern in self._malicious_patterns.items():
            if pattern.search(source_code):
                patterns.append(pattern_name)
        
        all_symbols = set()
        all_symbols.update(code_features.get('imports', set()))
        all_symbols.update(code_features.get('import_from', set()))
        
        for imp in all_symbols:
            for suspicious, reason in self._suspicious_imports.items():
                if suspicious in imp or imp == suspicious:
                    patterns.append(f'suspicious_import:{suspicious}')
        
        function_calls = code_features.get('function_calls', set())
        for combo, description in self._suspicious_function_combinations:
            matched = all(func in str(function_calls) for func in combo)
            if matched:
                patterns.append(f'suspicious_combo:{description}')
        
        if code_features.get('has_obfuscation', False):
            patterns.append('code_obfuscation')
        
        string_literals = code_features.get('string_literals', [])
        for s in string_literals:
            if self._looks_like_encoded_data(s):
                patterns.append('encoded_string_literal')
                break
        
        return patterns
    
    def _detect_malicious_indicators(self, source_code: str, code_features: Dict[str, Any]) -> List[Dict[str, Any]]:
        indicators = []
        
        function_calls = code_features.get('function_calls', set())
        imports = code_features.get('imports', set())
        imports.update(code_features.get('import_from', set()))
        
        for call in function_calls:
            if call == 'eval':
                indicators.append({
                    'type': 'code_execution',
                    'severity': 'high',
                    'description': '使用eval()函数执行动态代码',
                    'function': call
                })
            elif call == 'exec':
                indicators.append({
                    'type': 'code_execution',
                    'severity': 'critical',
                    'description': '使用exec()函数执行动态代码',
                    'function': call
                })
            elif 'pickle.load' in call or 'pickle.loads' in call:
                indicators.append({
                    'type': 'unsafe_deserialization',
                    'severity': 'critical',
                    'description': '使用pickle反序列化不可信数据',
                    'function': call
                })
        
        for imp in imports:
            if 'ctypes' in imp:
                indicators.append({
                    'type': 'low_level_access',
                    'severity': 'medium',
                    'description': '使用ctypes进行底层系统调用',
                    'import': imp
                })
            elif imp in ['win32api', 'win32process', '_winreg', 'winreg']:
                indicators.append({
                    'type': 'windows_system_access',
                    'severity': 'high',
                    'description': '访问Windows系统底层API',
                    'import': imp
                })
        
        obfuscation_score = code_features.get('obfuscation_score', 0)
        if obfuscation_score > 0.5:
            indicators.append({
                'type': 'code_obfuscation',
                'severity': 'high',
                'description': '检测到高度混淆的代码',
                'score': obfuscation_score
            })
        elif obfuscation_score > 0.3:
            indicators.append({
                'type': 'code_obfuscation',
                'severity': 'medium',
                'description': '检测到部分混淆的代码',
                'score': obfuscation_score
            })
        
        string_literals = code_features.get('string_literals', [])
        encoded_count = sum(1 for s in string_literals if self._looks_like_encoded_data(s))
        if encoded_count > 0:
            indicators.append({
                'type': 'encoded_data',
                'severity': 'medium',
                'description': '检测到编码的字符串数据',
                'count': encoded_count
            })
        
        for pattern_name, pattern in self._malicious_patterns.items():
            matches = pattern.findall(source_code)
            if matches:
                indicators.append({
                    'type': 'malicious_pattern',
                    'severity': 'high',
                    'description': f'检测到恶意模式: {pattern_name}',
                    'pattern': pattern_name,
                    'matches_count': len(matches)
                })
        
        return indicators
    
    def _analyze_with_transformers(self, source_code: str) -> Dict[str, Any]:
        if self._model is None or self._tokenizer is None:
            return {}
        
        try:
            import torch
            
            lines = source_code.split('\n')
            snippet = '\n'.join(lines[:100])
            if len(snippet) > 5000:
                snippet = snippet[:5000]
            
            inputs = self._tokenizer(
                snippet,
                return_tensors='pt',
                truncation=True,
                max_length=512
            )
            
            if self.nlp_config.use_gpu and torch.cuda.is_available():
                inputs = {k: v.to('cuda') for k, v in inputs.items()}
            
            with torch.no_grad():
                outputs = self._model(**inputs)
                predictions = torch.nn.functional.softmax(outputs.logits, dim=-1)
                
                sentiment_score = predictions[0][1].item() if predictions.shape[1] >= 2 else 0.5
            
            return {
                'sentiment_score': sentiment_score,
                'is_negative': sentiment_score > 0.5,
                'model_applied': True
            }
            
        except Exception:
            return {'model_applied': False}
    
    def _determine_primary_intent(
        self,
        intent_scores: Dict[IntentCategory, float],
        nlp_analysis: Dict[str, Any],
        malicious_indicators: List[Dict[str, Any]]
    ) -> Tuple[IntentCategory, float]:
        adjusted_scores = intent_scores.copy()
        
        if malicious_indicators:
            critical_count = sum(1 for ind in malicious_indicators if ind.get('severity') == 'critical')
            high_count = sum(1 for ind in malicious_indicators if ind.get('severity') == 'high')
            
            malicious_bonus = critical_count * 0.15 + high_count * 0.1
            adjusted_scores[IntentCategory.MALICIOUS_BEHAVIOR] += malicious_bonus
            adjusted_scores[IntentCategory.MALICIOUS_BEHAVIOR] = min(
                adjusted_scores[IntentCategory.MALICIOUS_BEHAVIOR], 1.0
            )
        
        if nlp_analysis.get('is_negative', False):
            adjusted_scores[IntentCategory.MALICIOUS_BEHAVIOR] += 0.1
        
        primary_intent = max(adjusted_scores, key=adjusted_scores.get)
        confidence = adjusted_scores[primary_intent]
        
        if primary_intent == IntentCategory.MALICIOUS_BEHAVIOR and confidence > 0.3:
            pass
        elif primary_intent == IntentCategory.UNKNOWN:
            primary_intent = IntentCategory.NORMAL_DEVELOPMENT
            confidence = 0.5
        
        return primary_intent, confidence
    
    def _assess_risk(
        self,
        primary_intent: IntentCategory,
        confidence: float,
        suspicious_patterns: List[str],
        malicious_indicators: List[Dict[str, Any]]
    ) -> RiskLevel:
        risk_score = 0.0
        
        if primary_intent == IntentCategory.MALICIOUS_BEHAVIOR:
            risk_score += confidence * 0.6
        elif primary_intent == IntentCategory.SYSTEM_CALLS:
            risk_score += confidence * 0.3
        elif primary_intent == IntentCategory.NETWORK_COMMUNICATION:
            risk_score += confidence * 0.2
        elif primary_intent == IntentCategory.CRYPTOGRAPHIC_OPERATIONS:
            risk_score += confidence * 0.15
        
        critical_count = sum(1 for ind in malicious_indicators if ind.get('severity') == 'critical')
        high_count = sum(1 for ind in malicious_indicators if ind.get('severity') == 'high')
        medium_count = sum(1 for ind in malicious_indicators if ind.get('severity') == 'medium')
        
        risk_score += critical_count * 0.25
        risk_score += high_count * 0.15
        risk_score += medium_count * 0.08
        
        for pattern in suspicious_patterns:
            if 'malicious' in pattern.lower():
                risk_score += 0.2
            elif 'suspicious' in pattern.lower():
                risk_score += 0.1
            elif 'obfuscation' in pattern.lower():
                risk_score += 0.15
        
        risk_score = min(risk_score, 1.0)
        
        if risk_score >= 0.7:
            return RiskLevel.CRITICAL
        elif risk_score >= 0.5:
            return RiskLevel.HIGH
        elif risk_score >= 0.3:
            return RiskLevel.MEDIUM
        elif risk_score >= 0.1:
            return RiskLevel.LOW
        else:
            return RiskLevel.SAFE
    
    def _generate_explanation(
        self,
        primary_intent: IntentCategory,
        confidence: float,
        risk_assessment: RiskLevel,
        suspicious_patterns: List[str],
        malicious_indicators: List[Dict[str, Any]]
    ) -> str:
        intent_descriptions = {
            IntentCategory.DATA_PROCESSING: '数据处理和分析',
            IntentCategory.NETWORK_COMMUNICATION: '网络通信操作',
            IntentCategory.FILE_OPERATIONS: '文件系统操作',
            IntentCategory.CRYPTOGRAPHIC_OPERATIONS: '加密和解密操作',
            IntentCategory.SYSTEM_CALLS: '系统级调用',
            IntentCategory.MALICIOUS_BEHAVIOR: '潜在恶意行为',
            IntentCategory.NORMAL_DEVELOPMENT: '正常开发模式',
            IntentCategory.UNKNOWN: '无法确定意图'
        }
        
        risk_descriptions = {
            RiskLevel.SAFE: '安全',
            RiskLevel.LOW: '低风险',
            RiskLevel.MEDIUM: '中等风险',
            RiskLevel.HIGH: '高风险',
            RiskLevel.CRITICAL: '严重风险'
        }
        
        parts = []
        
        parts.append(
            f"检测到主要代码意图为: {intent_descriptions.get(primary_intent, '未知')} "
            f"(置信度: {confidence:.2%})"
        )
        
        parts.append(f"风险评估: {risk_descriptions.get(risk_assessment, '未知')}")
        
        if suspicious_patterns:
            pattern_desc = []
            for p in suspicious_patterns:
                if p.startswith('suspicious_import:'):
                    imp = p.split(':', 1)[1]
                    reason = self._suspicious_imports.get(imp, '可疑的导入模块')
                    pattern_desc.append(f"导入可疑模块: {imp} - {reason}")
                elif p.startswith('suspicious_combo:'):
                    pattern_desc.append(f"可疑函数组合: {p.split(':', 1)[1]}")
                elif p == 'code_obfuscation':
                    pattern_desc.append("检测到代码混淆")
                elif p == 'encoded_string_literal':
                    pattern_desc.append("检测到编码的字符串字面量")
                else:
                    pattern_desc.append(f"检测到模式: {p}")
            
            parts.append("可疑模式: " + "; ".join(pattern_desc))
        
        if malicious_indicators:
            indicator_desc = []
            for ind in malicious_indicators:
                indicator_desc.append(f"[{ind.get('severity', 'unknown').upper()}] {ind.get('description', '')}")
            
            parts.append("恶意指标: " + "; ".join(indicator_desc))
        
        return " | ".join(parts)
    
    def analyze_directory(self, directory_path: str) -> List[IntentResult]:
        from pathlib import Path
        
        directory_path = Path(directory_path)
        results = []
        
        if not directory_path.is_dir():
            return [self.analyze_file(str(directory_path))]
        
        for file_path in directory_path.rglob('*.py'):
            if self._should_skip(file_path):
                continue
            result = self.analyze_file(str(file_path))
            results.append(result)
        
        return results
    
    def _should_skip(self, file_path: Path) -> bool:
        excluded_dirs = self.config.security.excluded_dirs
        for part in file_path.parts:
            if part in excluded_dirs:
                return True
        
        excluded_files = self.config.security.excluded_files
        import fnmatch
        for pattern in excluded_files:
            if fnmatch.fnmatch(file_path.name, pattern):
                return True
        
        return False


class IntentModelTrainer:
    
    def __init__(self, config=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
    
    def train_intent_classifier(self, training_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        raise NotImplementedError(
            "模型训练功能需要完整的transformers和pytorch环境。"
            "请参考PyEcoGuard文档以获取完整训练设置。"
        )
    
    def fine_tune_on_malware_samples(self, malware_samples_path: str) -> Dict[str, Any]:
        raise NotImplementedError(
            "恶意软件样本微调功能需要额外的安全许可。"
        )
