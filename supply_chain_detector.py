"""
PyEcoGuard - Python生态智能卫士
供应链投毒攻击检测模块
检测伪装成正常依赖包的供应链攻击，包括Typosquatting、依赖混淆、恶意安装脚本等
"""

import os
import re
import ast
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
from urllib.parse import urlparse


class SupplyChainAttackType(Enum):
    TYPO_SQUATTING = 'typo_squatting'
    DEPENDENCY_CONFUSION = 'dependency_confusion'
    MALICIOUS_INSTALL_SCRIPT = 'malicious_install_script'
    STARJACKING = 'starjacking'
    BRAND_JACKING = 'brand_jacking'
    REPOJACKING = 'repojacking'
    NAMESQUATTING = 'namesquatting'
    UNTRUSTED_REGISTRY = 'untrusted_registry'


class DetectionConfidence(Enum):
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CERTAIN = 'certain'


@dataclass
class SupplyChainDetection:
    attack_type: SupplyChainAttackType
    confidence: DetectionConfidence
    title: str
    description: str
    package_name: str
    package_version: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    mitigation: str = ''
    severity: str = 'high'
    references: List[str] = field(default_factory=list)
    indicators: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'attack_type': self.attack_type.value,
            'confidence': self.confidence.value,
            'title': self.title,
            'description': self.description,
            'package_name': self.package_name,
            'package_version': self.package_version,
            'evidence': self.evidence,
            'mitigation': self.mitigation,
            'severity': self.severity,
            'references': self.references,
            'indicators': self.indicators
        }


@dataclass
class DependencyInfo:
    name: str
    version_spec: str
    source: str
    file_path: str
    line_number: int = 0
    extras: List[str] = field(default_factory=list)
    markers: Optional[str] = None


@dataclass
class SupplyChainScanResult:
    file_path: str
    detections: List[SupplyChainDetection] = field(default_factory=list)
    dependencies: List[DependencyInfo] = field(default_factory=list)
    risk_score: float = 0.0
    scan_time_ms: float = 0.0
    warnings: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'file_path': self.file_path,
            'detections': [d.to_dict() for d in self.detections],
            'dependencies': [
                {
                    'name': d.name,
                    'version_spec': d.version_spec,
                    'source': d.source,
                    'file_path': d.file_path,
                    'line_number': d.line_number,
                    'extras': d.extras,
                    'markers': d.markers
                }
                for d in self.dependencies
            ],
            'risk_score': self.risk_score,
            'scan_time_ms': self.scan_time_ms,
            'warnings': self.warnings
        }


class SupplyChainDetector:
    
    _POPULAR_PACKAGES: Set[str] = {
        'requests', 'urllib3', 'numpy', 'pandas', 'django', 'flask',
        'tensorflow', 'torch', 'scipy', 'scikit-learn', 'beautifulsoup4',
        'selenium', 'pillow', 'pyyaml', 'lxml', 'sqlalchemy', 'aiohttp',
        'fastapi', 'pydantic', 'redis', 'celery', 'pytest', 'jupyter',
        'jupyterlab', 'notebook', 'matplotlib', 'seaborn', 'plotly',
        'cryptography', 'paramiko', 'pyopenssl', 'werkzeug', 'gunicorn',
        'uvicorn', 'httpx', 'aiofiles', 'python-dateutil', 'pytz',
        'arrow', 'pendulum', 'click', 'typer', 'rich', 'tqdm',
        'loguru', 'structlog', 'pydantic-settings', 'dynaconf',
        'python-dotenv', 'toml', 'tomli', 'tomlkit', 'pyproject-toml',
        'setuptools', 'wheel', 'pip', 'pip-tools', 'pipenv', 'poetry',
        'virtualenv', 'tox', 'coverage', 'pytest-cov', 'flake8', 'ruff',
        'mypy', 'pyright', 'black', 'isort', 'autopep8', 'pre-commit',
        'bandit', 'safety', 'pip-audit', 'pyupio', 'dependabot',
        'awscli', 'boto3', 'botocore', 'google-api-python-client',
        'oauth2client', 'google-auth', 'azure-storage-blob', 'azure-core',
        'azure-identity', 'mysql-connector-python', 'psycopg2-binary',
        'psycopg2', 'sqlite3', 'sqlalchemy', 'alembic', 'peewee',
        'tortoise-orm', 'pony', 'django-orm', 'mongoengine', 'pymongo',
        'redis', 'celery', 'rq', 'huey', ' dramatiq',
        'kafka-python', 'confluent-kafka', 'pika', 'rabbitmq',
        'elasticsearch', 'opensearch-py', 'solr',
        'openai', 'anthropic', 'cohere', 'langchain', 'llama-index',
        'transformers', 'accelerate', 'datasets', 'evaluate',
        'torchvision', 'torchaudio', 'torchtext', 'lightning',
        'xgboost', 'lightgbm', 'catboost', 'optuna', 'hyperopt',
        'ray', 'modin', 'vaex', 'dask', 'pyspark', 'koalas',
        'pytest', 'unittest', 'nose', 'robotframework', 'behave',
        'selenium', 'playwright', 'appium', 'cypress',
        'locust', 'jmeter', 'k6',
        'prometheus-client', 'statsd', 'datadog', 'newrelic',
        'sentry-sdk', 'bugsnag', 'rollbar',
        'pyinstaller', 'cx_Freeze', 'nuitka', 'briefcase',
        'pyarmor', 'cython', 'mypyc', 'numba',
        'swig', 'cffi', 'pybind11', 'nanobind'
    }
    
    _INSTALL_SCRIPT_MALICIOUS_PATTERNS: List[Tuple[str, str, str]] = [
        (
            r'(?:eval|exec|__import__|compile)\s*\(',
            '动态代码执行',
            '安装脚本中发现动态代码执行函数，可能是后门'
        ),
        (
            r'subprocess\.(?:Popen|call|run|check_output|check_call)',
            '子进程执行',
            '安装脚本中发现子进程执行，可能执行恶意命令'
        ),
        (
            r'os\.(?:system|popen|exec|spawn)',
            '系统命令执行',
            '安装脚本直接执行系统命令'
        ),
        (
            r'(?:socket|http|urllib|requests)\s*\.\s*(?:connect|get|post|urlopen)',
            '网络连接',
            '安装脚本中发现网络连接代码，可能下载恶意payload'
        ),
        (
            r'(?:base64|binascii|codecs)\s*\.\s*(?:b64decode|a2b_hex|decode)',
            '编码数据解码',
            '安装脚本中发现编码数据解码，可能隐藏恶意代码'
        ),
        (
            r'(?:pickle|marshal)\s*\.\s*(?:load|loads)',
            '不安全反序列化',
            '安装脚本中发现不安全的反序列化操作'
        ),
        (
            r'(?:ctypes|_ctypes|windll|cdll|oledll)',
            '底层系统调用',
            '安装脚本使用ctypes直接调用系统API'
        ),
        (
            r'(?:__builtins__|__import__|globals|locals|vars)',
            '内置函数滥用',
            '安装脚本访问并可能修改内置命名空间'
        ),
        (
            r'(?:GetAsyncKeyState|keyboard|pynput|hook)',
            '键盘监控',
            '安装脚本包含键盘监控功能'
        ),
        (
            r'(?:screenshot|ImageGrab|pyautogui|mss)',
            '屏幕捕获',
            '安装脚本包含屏幕捕获功能'
        ),
        (
            r'(?:miner|cryptonight|stratum|monero|bitcoin)',
            '加密货币挖矿',
            '安装脚本包含加密货币挖矿代码'
        ),
        (
            r'(?:reverse.*shell|bind.*shell|connect.*back)',
            '反向Shell',
            '安装脚本包含反向Shell模式'
        ),
        (
            r'(?:sudo|chmod\s+777|chown|setuid|setgid)',
            '权限提升',
            '安装脚本尝试修改权限或提升权限'
        ),
        (
            r'(?:registry|winreg|_winreg|HKEY_|RegOpen|RegCreate)',
            '注册表操作',
            '安装脚本操作Windows注册表'
        ),
        (
            r'(?:Startup|runonce|schtasks|crontab|@reboot|systemctl)',
            '持久化机制',
            '安装脚本包含持久化机制'
        )
    ]
    
    _SUSPICIOUS_VERSION_SPECIFIERS: List[str] = [
        '==0.0.0',
        '==999.999.999',
        '==0.0.1',
        '==1.0.0',
        '*',
        ''
    ]
    
    _UNTRUSTED_REGISTRIES: List[str] = [
        'http://',
        'devpi',
        'local',
        'private',
        'testpypi'
    ]
    
    def __init__(self, config=None, threat_intel=None, nlp_analyzer=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        self.supply_chain_config = config.supply_chain
        
        self._threat_intel = threat_intel
        self._nlp_analyzer = nlp_analyzer
        
        if self._threat_intel is None:
            try:
                from threat_intelligence import create_threat_intel
                self._threat_intel = create_threat_intel(config)
            except ImportError:
                pass
        
        if self._nlp_analyzer is None:
            try:
                from nlp_analyzer import IntentAnalyzer
                self._nlp_analyzer = IntentAnalyzer(config)
            except ImportError:
                pass
    
    def scan_dependency_file(self, file_path: str) -> SupplyChainScanResult:
        import time
        start_time = time.time()
        
        file_path = Path(file_path)
        
        if not file_path.exists():
            return SupplyChainScanResult(
                file_path=str(file_path),
                warnings=['文件不存在']
            )
        
        file_name = file_path.name.lower()
        
        if file_name == 'requirements.txt' or file_name.endswith('.txt'):
            return self._scan_requirements_txt(file_path, start_time)
        elif file_name == 'setup.py':
            return self._scan_setup_py(file_path, start_time)
        elif file_name == 'pyproject.toml':
            return self._scan_pyproject_toml(file_path, start_time)
        elif file_name == 'setup.cfg':
            return self._scan_setup_cfg(file_path, start_time)
        elif file_name == 'pipfile' or file_name == 'pipfile.lock':
            return self._scan_pipfile(file_path, start_time)
        elif file_name == 'poetry.lock':
            return self._scan_poetry_lock(file_path, start_time)
        else:
            return SupplyChainScanResult(
                file_path=str(file_path),
                warnings=[f'不支持的文件类型: {file_name}']
            )
    
    def _scan_requirements_txt(self, file_path: Path, start_time: float) -> SupplyChainScanResult:
        detections: List[SupplyChainDetection] = []
        dependencies: List[DependencyInfo] = []
        warnings: List[str] = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            for line_num, line in enumerate(lines, 1):
                line = line.strip()
                
                if not line or line.startswith('#'):
                    continue
                
                if line.startswith('-e') or line.startswith('--editable'):
                    warnings.append(f'第 {line_num} 行: 发现可编辑安装，可能存在风险')
                    continue
                
                if line.startswith('-r') or line.startswith('--requirement'):
                    warnings.append(f'第 {line_num} 行: 发现引用其他requirements文件')
                    continue
                
                if line.startswith('-i') or line.startswith('--index-url'):
                    url_part = line[2:].strip() if line.startswith('-i') else line[11:].strip()
                    url_part = url_part.split()[0] if url_part else ''
                    
                    for untrusted in self._UNTRUSTED_REGISTRIES:
                        if untrusted.lower() in url_part.lower() or url_part.startswith('http://'):
                            detection = SupplyChainDetection(
                                attack_type=SupplyChainAttackType.UNTRUSTED_REGISTRY,
                                confidence=DetectionConfidence.MEDIUM,
                                title='使用不受信任的包索引',
                                description=f'发现使用不受信任的PyPI索引源: {url_part}',
                                package_name='<index-url>',
                                evidence=[f'第 {line_num} 行: {line}'],
                                mitigation='仅使用可信的PyPI镜像源，如 https://pypi.org/simple/',
                                severity='high'
                            )
                            detections.append(detection)
                            break
                    continue
                
                if line.startswith('--'):
                    continue
                
                dep_info = self._parse_requirement_line(line, str(file_path), line_num)
                if dep_info:
                    dependencies.append(dep_info)
                    
                    dep_detections = self._analyze_dependency(dep_info)
                    detections.extend(dep_detections)
            
            risk_score = self._calculate_risk_score(detections)
            
            return SupplyChainScanResult(
                file_path=str(file_path),
                detections=detections,
                dependencies=dependencies,
                risk_score=risk_score,
                scan_time_ms=(time.time() - start_time) * 1000,
                warnings=warnings
            )
            
        except Exception as e:
            return SupplyChainScanResult(
                file_path=str(file_path),
                warnings=[f'解析错误: {str(e)}']
            )
    
    def _parse_requirement_line(self, line: str, file_path: str, line_num: int) -> Optional[DependencyInfo]:
        try:
            extras = []
            markers = None
            
            extras_match = re.search(r'\[([^\]]+)\]', line)
            if extras_match:
                extras = [e.strip() for e in extras_match.group(1).split(',')]
                line = line[:extras_match.start()] + line[extras_match.end():]
            
            markers_match = re.search(r';\s*(.*)$', line)
            if markers_match:
                markers = markers_match.group(1).strip()
                line = line[:markers_match.start()]
            
            version_match = re.search(r'([<>=!~]+.*)$', line)
            if version_match:
                version_spec = version_match.group(1).strip()
                name = line[:version_match.start()].strip()
            else:
                version_spec = ''
                name = line.strip()
            
            name = re.split(r'[<>=!~; \[]', name)[0].strip()
            
            if not name:
                return None
            
            return DependencyInfo(
                name=name,
                version_spec=version_spec,
                source='requirements.txt',
                file_path=file_path,
                line_number=line_num,
                extras=extras,
                markers=markers
            )
            
        except Exception:
            return None
    
    def _scan_setup_py(self, file_path: Path, start_time: float) -> SupplyChainScanResult:
        detections: List[SupplyChainDetection] = []
        dependencies: List[DependencyInfo] = []
        warnings: List[str] = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            script_detections = self._analyze_install_script(source_code, str(file_path))
            detections.extend(script_detections)
            
            dependencies = self._extract_dependencies_from_setup_py(source_code, str(file_path))
            
            for dep in dependencies:
                dep_detections = self._analyze_dependency(dep)
                detections.extend(dep_detections)
            
            risk_score = self._calculate_risk_score(detections)
            
            return SupplyChainScanResult(
                file_path=str(file_path),
                detections=detections,
                dependencies=dependencies,
                risk_score=risk_score,
                scan_time_ms=(time.time() - start_time) * 1000,
                warnings=warnings
            )
            
        except Exception as e:
            return SupplyChainScanResult(
                file_path=str(file_path),
                warnings=[f'解析错误: {str(e)}']
            )
    
    def _scan_pyproject_toml(self, file_path: Path, start_time: float) -> SupplyChainScanResult:
        detections: List[SupplyChainDetection] = []
        dependencies: List[DependencyInfo] = []
        warnings: List[str] = []
        
        try:
            import tomllib
            with open(file_path, 'rb') as f:
                config = tomllib.load(f)
            
            project_deps = config.get('project', {}).get('dependencies', [])
            for i, dep in enumerate(project_deps):
                dep_info = self._parse_pep508_dependency(dep, str(file_path), i + 1)
                if dep_info:
                    dependencies.append(dep_info)
                    dep_detections = self._analyze_dependency(dep_info)
                    detections.extend(dep_detections)
            
            optional_deps = config.get('project', {}).get('optional-dependencies', {})
            for extra, deps in optional_deps.items():
                for i, dep in enumerate(deps):
                    dep_info = self._parse_pep508_dependency(dep, str(file_path), i + 1)
                    if dep_info:
                        dep_info.extras.append(extra)
                        dependencies.append(dep_info)
                        dep_detections = self._analyze_dependency(dep_info)
                        detections.extend(dep_detections)
            
            poetry_deps = config.get('tool', {}).get('poetry', {}).get('dependencies', {})
            for dep_name, dep_spec in poetry_deps.items():
                if dep_name == 'python':
                    continue
                
                version_spec = dep_spec if isinstance(dep_spec, str) else ''
                if isinstance(dep_spec, dict):
                    version_spec = dep_spec.get('version', '')
                
                dep_info = DependencyInfo(
                    name=dep_name,
                    version_spec=version_spec,
                    source='pyproject.toml[poetry]',
                    file_path=str(file_path),
                    line_number=0
                )
                dependencies.append(dep_info)
                dep_detections = self._analyze_dependency(dep_info)
                detections.extend(dep_detections)
            
            risk_score = self._calculate_risk_score(detections)
            
            return SupplyChainScanResult(
                file_path=str(file_path),
                detections=detections,
                dependencies=dependencies,
                risk_score=risk_score,
                scan_time_ms=(time.time() - start_time) * 1000,
                warnings=warnings
            )
            
        except ImportError:
            warnings.append('需要 tomllib 模块来解析 pyproject.toml')
            return SupplyChainScanResult(
                file_path=str(file_path),
                warnings=warnings
            )
        except Exception as e:
            return SupplyChainScanResult(
                file_path=str(file_path),
                warnings=[f'解析错误: {str(e)}']
            )
    
    def _scan_setup_cfg(self, file_path: Path, start_time: float) -> SupplyChainScanResult:
        return SupplyChainScanResult(
            file_path=str(file_path),
            warnings=['setup.cfg 分析功能正在开发中']
        )
    
    def _scan_pipfile(self, file_path: Path, start_time: float) -> SupplyChainScanResult:
        return SupplyChainScanResult(
            file_path=str(file_path),
            warnings=['Pipfile 分析功能正在开发中']
        )
    
    def _scan_poetry_lock(self, file_path: Path, start_time: float) -> SupplyChainScanResult:
        return SupplyChainScanResult(
            file_path=str(file_path),
            warnings=['poetry.lock 分析功能正在开发中']
        )
    
    def _extract_dependencies_from_setup_py(self, source_code: str, file_path: str) -> List[DependencyInfo]:
        dependencies: List[DependencyInfo] = []
        
        try:
            install_requires_match = re.search(
                r'install_requires\s*=\s*\[([^\]]*)\]',
                source_code,
                re.DOTALL
            )
            if install_requires_match:
                requires_content = install_requires_match.group(1)
                dep_strings = re.findall(r"['\"]([^'\"]+)['\"]", requires_content)
                
                for i, dep_str in enumerate(dep_strings):
                    dep_info = self._parse_requirement_line(dep_str, file_path, 0)
                    if dep_info:
                        dependencies.append(dep_info)
            
            setup_requires_match = re.search(
                r'setup_requires\s*=\s*\[([^\]]*)\]',
                source_code,
                re.DOTALL
            )
            if setup_requires_match:
                requires_content = setup_requires_match.group(1)
                dep_strings = re.findall(r"['\"]([^'\"]+)['\"]", requires_content)
                
                for i, dep_str in enumerate(dep_strings):
                    dep_info = self._parse_requirement_line(dep_str, file_path, 0)
                    if dep_info:
                        dep_info.extras.append('setup')
                        dependencies.append(dep_info)
            
            tests_require_match = re.search(
                r'tests_require\s*=\s*\[([^\]]*)\]',
                source_code,
                re.DOTALL
            )
            if tests_require_match:
                requires_content = tests_require_match.group(1)
                dep_strings = re.findall(r"['\"]([^'\"]+)['\"]", requires_content)
                
                for i, dep_str in enumerate(dep_strings):
                    dep_info = self._parse_requirement_line(dep_str, file_path, 0)
                    if dep_info:
                        dep_info.extras.append('tests')
                        dependencies.append(dep_info)
            
            extras_require_match = re.search(
                r'extras_require\s*=\s*\{([^}]*)\}',
                source_code,
                re.DOTALL
            )
            if extras_require_match:
                extras_content = extras_require_match.group(1)
                
                for extra_match in re.finditer(r"['\"]([^'\"]+)['\"]\s*:\s*\[([^\]]*)\]", extras_content, re.DOTALL):
                    extra_name = extra_match.group(1)
                    dep_content = extra_match.group(2)
                    dep_strings = re.findall(r"['\"]([^'\"]+)['\"]", dep_content)
                    
                    for dep_str in dep_strings:
                        dep_info = self._parse_requirement_line(dep_str, file_path, 0)
                        if dep_info:
                            dep_info.extras.append(extra_name)
                            dependencies.append(dep_info)
            
        except Exception:
            pass
        
        return dependencies
    
    def _parse_pep508_dependency(self, dep_str: str, file_path: str, line_num: int) -> Optional[DependencyInfo]:
        try:
            return self._parse_requirement_line(dep_str, file_path, line_num)
        except Exception:
            return None
    
    def _analyze_dependency(self, dep: DependencyInfo) -> List[SupplyChainDetection]:
        detections: List[SupplyChainDetection] = []
        
        if self.supply_chain_config.check_pypi_malicious:
            if self._threat_intel:
                threat_result = self._threat_intel.query_package(dep.name)
                
                if threat_result.is_malicious:
                    for threat in threat_result.threats:
                        detection = SupplyChainDetection(
                            attack_type=self._map_threat_type(threat.threat_type.value),
                            confidence=self._map_confidence(threat.confidence),
                            title=threat.title,
                            description=threat.description,
                            package_name=dep.name,
                            package_version=dep.version_spec,
                            evidence=[f'威胁ID: {threat.threat_id}', f'来源: {threat.source}'],
                            mitigation=threat.mitigation,
                            severity=threat.severity.value
                        )
                        detections.append(detection)
        
        if self.supply_chain_config.check_dependency_confusion:
            confusion_detections = self._check_dependency_confusion(dep)
            detections.extend(confusion_detections)
        
        return detections
    
    def _check_dependency_confusion(self, dep: DependencyInfo) -> List[SupplyChainDetection]:
        detections: List[SupplyChainDetection] = []
        
        package_name = dep.name.lower()
        
        if package_name in self._POPULAR_PACKAGES:
            return detections
        
        for popular_pkg in self._POPULAR_PACKAGES:
            similarity = self._calculate_name_similarity(package_name, popular_pkg)
            
            if similarity > 0.8 and package_name != popular_pkg:
                detection = SupplyChainDetection(
                    attack_type=SupplyChainAttackType.TYPO_SQUATTING,
                    confidence=DetectionConfidence.HIGH if similarity > 0.9 else DetectionConfidence.MEDIUM,
                    title=f'疑似 Typosquatting 包: {dep.name}',
                    description=f'包名 "{dep.name}" 与流行包 "{popular_pkg}" 相似度高达 {similarity:.0%}，'
                               f'可能是 Typosquatting 攻击。',
                    package_name=dep.name,
                    package_version=dep.version_spec,
                    evidence=[
                        f'与流行包 "{popular_pkg}" 的相似度: {similarity:.2%}',
                        f'流行包下载量: 极高'
                    ],
                    mitigation=f'请确认您需要的是 "{popular_pkg}" 而不是 "{dep.name}"，'
                              f'或在 https://pypi.org/project/{dep.name} 验证该包的真实性。',
                    severity='critical' if similarity > 0.9 else 'high'
                )
                detections.append(detection)
                break
        
        internal_patterns = [
            r'^internal-',
            r'^private-',
            r'^company-',
            r'^local-',
            r'^dev-',
            r'-internal$',
            r'-private$',
            r'-local$'
        ]
        
        for pattern in internal_patterns:
            if re.match(pattern, package_name, re.IGNORECASE):
                detection = SupplyChainDetection(
                    attack_type=SupplyChainAttackType.DEPENDENCY_CONFUSION,
                    confidence=DetectionConfidence.MEDIUM,
                    title=f'疑似依赖混淆攻击: {dep.name}',
                    description=f'包名 "{dep.name}" 看起来像是内部包命名，'
                               f'可能存在依赖混淆攻击风险。',
                    package_name=dep.name,
                    package_version=dep.version_spec,
                    evidence=[f'包名符合内部命名模式: {pattern}'],
                    mitigation='确保私有包在内部PyPI索引和公共PyPI上都有占位包，'
                              '或使用--no-index明确指定私有索引。',
                    severity='high'
                )
                detections.append(detection)
                break
        
        if dep.version_spec in self._SUSPICIOUS_VERSION_SPECIFIERS or not dep.version_spec:
            detection = SupplyChainDetection(
                attack_type=SupplyChainAttackType.DEPENDENCY_CONFUSION,
                confidence=DetectionConfidence.LOW,
                title=f'无版本约束的依赖: {dep.name}',
                description=f'依赖 "{dep.name}" 没有指定版本约束或使用了可疑的版本号，'
                           f'这可能导致依赖混淆攻击。',
                package_name=dep.name,
                package_version=dep.version_spec or '(无版本)',
                evidence=[f'版本约束: {dep.version_spec or "无"}'],
                mitigation='为所有依赖指定明确的版本范围，如 >=1.0,<2.0',
                severity='medium'
            )
            detections.append(detection)
        
        return detections
    
    def _calculate_name_similarity(self, name1: str, name2: str) -> float:
        name1 = name1.lower().replace('-', '_').replace('.', '_')
        name2 = name2.lower().replace('-', '_').replace('.', '_')
        
        if name1 == name2:
            return 1.0
        
        len1, len2 = len(name1), len(name2)
        if len1 == 0 or len2 == 0:
            return 0.0
        
        if len1 > len2:
            name1, name2 = name2, name1
            len1, len2 = len2, len1
        
        dp = [[0] * (len2 + 1) for _ in range(len1 + 1)]
        
        for i in range(len1 + 1):
            dp[i][0] = i
        for j in range(len2 + 1):
            dp[0][j] = j
        
        for i in range(1, len1 + 1):
            for j in range(1, len2 + 1):
                if name1[i-1] == name2[j-1]:
                    cost = 0
                else:
                    cost = 1
                dp[i][j] = min(
                    dp[i-1][j] + 1,
                    dp[i][j-1] + 1,
                    dp[i-1][j-1] + cost
                )
        
        distance = dp[len1][len2]
        max_len = max(len1, len2)
        similarity = 1.0 - (distance / max_len)
        
        if name2.startswith(name1) or name1.startswith(name2):
            similarity += 0.1
        if name2.endswith(name1) or name1.endswith(name2):
            similarity += 0.05
        
        common_chars = set(name1) & set(name2)
        if len(common_chars) >= min(len(name1), len(name2)) * 0.8:
            similarity += 0.05
        
        return min(similarity, 1.0)
    
    def _analyze_install_script(self, source_code: str, file_path: str) -> List[SupplyChainDetection]:
        detections: List[SupplyChainDetection] = []
        
        for pattern, pattern_name, description in self._INSTALL_SCRIPT_MALICIOUS_PATTERNS:
            matches = list(re.finditer(pattern, source_code, re.IGNORECASE | re.MULTILINE))
            
            if matches:
                evidence = []
                for match in matches[:5]:
                    line_num = source_code[:match.start()].count('\n') + 1
                    context = source_code[max(0, match.start() - 20):min(len(source_code), match.end() + 20)]
                    evidence.append(f'第 {line_num} 行: ...{context}...')
                
                if len(matches) > 5:
                    evidence.append(f'... 还有 {len(matches) - 5} 处匹配')
                
                severity = 'critical' if pattern_name in ['动态代码执行', '反向Shell', '加密货币挖矿'] else 'high'
                confidence = DetectionConfidence.HIGH if len(matches) > 1 else DetectionConfidence.MEDIUM
                
                detection = SupplyChainDetection(
                    attack_type=SupplyChainAttackType.MALICIOUS_INSTALL_SCRIPT,
                    confidence=confidence,
                    title=f'安装脚本中发现 {pattern_name}',
                    description=description,
                    package_name='<install-script>',
                    evidence=evidence,
                    mitigation=f'检查 {file_path} 中的安装代码，确认 {pattern_name} 是否必要。'
                              '恶意软件通常在安装时执行恶意payload。',
                    severity=severity
                )
                detections.append(detection)
        
        if self._nlp_analyzer:
            try:
                intent_result = self._nlp_analyzer.analyze_code(source_code, file_path)
                
                if intent_result.primary_intent.value in ['malicious_behavior', 'system_calls']:
                    if intent_result.risk_assessment.value in ['high', 'critical']:
                        detection = SupplyChainDetection(
                            attack_type=SupplyChainAttackType.MALICIOUS_INSTALL_SCRIPT,
                            confidence=DetectionConfidence.HIGH,
                            title='NLP分析检测到潜在恶意行为',
                            description=intent_result.explanation,
                            package_name='<install-script>',
                            evidence=[
                                f'主要意图: {intent_result.primary_intent.value}',
                                f'置信度: {intent_result.confidence:.2%}',
                                f'风险评估: {intent_result.risk_assessment.value}',
                                f'可疑模式: {", ".join(intent_result.suspicious_patterns)}'
                            ],
                            mitigation='仔细审查安装脚本中的代码逻辑。',
                            severity='high'
                        )
                        detections.append(detection)
            except Exception:
                pass
        
        return detections
    
    def scan_package_directory(self, package_path: str) -> SupplyChainScanResult:
        import time
        start_time = time.time()
        
        package_path = Path(package_path)
        all_detections: List[SupplyChainDetection] = []
        all_dependencies: List[DependencyInfo] = []
        all_warnings: List[str] = []
        
        if not package_path.is_dir():
            return SupplyChainScanResult(
                file_path=str(package_path),
                warnings=['不是目录']
            )
        
        setup_py = package_path / 'setup.py'
        if setup_py.exists():
            result = self._scan_setup_py(setup_py, start_time)
            all_detections.extend(result.detections)
            all_dependencies.extend(result.dependencies)
            all_warnings.extend(result.warnings)
        
        pyproject_toml = package_path / 'pyproject.toml'
        if pyproject_toml.exists():
            result = self._scan_pyproject_toml(pyproject_toml, start_time)
            all_detections.extend(result.detections)
            all_dependencies.extend(result.dependencies)
            all_warnings.extend(result.warnings)
        
        for req_file in package_path.rglob('requirements*.txt'):
            result = self._scan_requirements_txt(req_file, start_time)
            all_detections.extend(result.detections)
            all_dependencies.extend(result.dependencies)
            all_warnings.extend(result.warnings)
        
        risk_score = self._calculate_risk_score(all_detections)
        
        return SupplyChainScanResult(
            file_path=str(package_path),
            detections=all_detections,
            dependencies=all_dependencies,
            risk_score=risk_score,
            scan_time_ms=(time.time() - start_time) * 1000,
            warnings=all_warnings
        )
    
    def _calculate_risk_score(self, detections: List[SupplyChainDetection]) -> float:
        risk_score = 0.0
        
        for detection in detections:
            severity_weight = {
                'critical': 0.25,
                'high': 0.15,
                'medium': 0.08,
                'low': 0.03
            }
            
            confidence_weight = {
                DetectionConfidence.CERTAIN: 1.0,
                DetectionConfidence.HIGH: 0.8,
                DetectionConfidence.MEDIUM: 0.6,
                DetectionConfidence.LOW: 0.3
            }
            
            weight = severity_weight.get(detection.severity, 0.05)
            weight *= confidence_weight.get(detection.confidence, 0.5)
            risk_score += weight
        
        return min(risk_score, 1.0)
    
    def _map_threat_type(self, threat_type: str) -> SupplyChainAttackType:
        mapping = {
            'malicious_package': SupplyChainAttackType.MALICIOUS_INSTALL_SCRIPT,
            'typo_squatting': SupplyChainAttackType.TYPO_SQUATTING,
            'dependency_confusion': SupplyChainAttackType.DEPENDENCY_CONFUSION
        }
        return mapping.get(threat_type, SupplyChainAttackType.MALICIOUS_INSTALL_SCRIPT)
    
    def _map_confidence(self, confidence: float) -> DetectionConfidence:
        if confidence >= 0.9:
            return DetectionConfidence.CERTAIN
        elif confidence >= 0.7:
            return DetectionConfidence.HIGH
        elif confidence >= 0.5:
            return DetectionConfidence.MEDIUM
        else:
            return DetectionConfidence.LOW
    
    def check_package_name(self, package_name: str) -> List[SupplyChainDetection]:
        detections: List[SupplyChainDetection] = []
        
        dep = DependencyInfo(
            name=package_name,
            version_spec='',
            source='manual_check',
            file_path='',
            line_number=0
        )
        
        detections.extend(self._check_dependency_confusion(dep))
        
        return detections


def create_supply_chain_detector(config=None, threat_intel=None, nlp_analyzer=None) -> SupplyChainDetector:
    return SupplyChainDetector(config, threat_intel, nlp_analyzer)
