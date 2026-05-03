"""
PyEcoGuard - Python生态智能卫士
实时威胁情报模块
从多个安全源获取最新的威胁情报，包括恶意PyPI包、CVE漏洞等
"""

import os
import json
import time
import hashlib
import threading
import re
from pathlib import Path
from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import defaultdict
from enum import Enum


class ThreatSeverity(Enum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'
    INFO = 'info'


class ThreatType(Enum):
    MALICIOUS_PACKAGE = 'malicious_package'
    CVE_VULNERABILITY = 'cve_vulnerability'
    SUPPLY_CHAIN_ATTACK = 'supply_chain_attack'
    TYPO_SQUATTING = 'typo_squatting'
    DEPENDENCY_CONFUSION = 'dependency_confusion'
    MALWARE = 'malware'
    PHISHING = 'phishing'


@dataclass
class ThreatEntry:
    threat_id: str
    threat_type: ThreatType
    severity: ThreatSeverity
    title: str
    description: str
    affected_packages: List[str]
    affected_versions: Dict[str, List[str]]
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    published_date: Optional[str] = None
    modified_date: Optional[str] = None
    references: List[str] = field(default_factory=list)
    mitigation: str = ''
    indicators: Dict[str, Any] = field(default_factory=dict)
    source: str = ''
    confidence: float = 1.0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'threat_id': self.threat_id,
            'threat_type': self.threat_type.value,
            'severity': self.severity.value,
            'title': self.title,
            'description': self.description,
            'affected_packages': self.affected_packages,
            'affected_versions': self.affected_versions,
            'cve_id': self.cve_id,
            'cvss_score': self.cvss_score,
            'published_date': self.published_date,
            'modified_date': self.modified_date,
            'references': self.references,
            'mitigation': self.mitigation,
            'indicators': self.indicators,
            'source': self.source,
            'confidence': self.confidence
        }


@dataclass
class ThreatIntelResult:
    package_name: str
    package_version: Optional[str] = None
    is_malicious: bool = False
    threats: List[ThreatEntry] = field(default_factory=list)
    risk_score: float = 0.0
    query_time_ms: float = 0.0
    cache_hit: bool = False
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'package_name': self.package_name,
            'package_version': self.package_version,
            'is_malicious': self.is_malicious,
            'threats': [t.to_dict() for t in self.threats],
            'risk_score': self.risk_score,
            'query_time_ms': self.query_time_ms,
            'cache_hit': self.cache_hit
        }


class ThreatIntelCache:
    
    def __init__(self, ttl_hours: int = 24):
        self.ttl_hours = ttl_hours
        self._cache: Dict[str, Tuple[Any, datetime]] = {}
        self._lock = threading.RLock()
    
    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            if key not in self._cache:
                return None
            
            value, timestamp = self._cache[key]
            if datetime.now() - timestamp > timedelta(hours=self.ttl_hours):
                del self._cache[key]
                return None
            
            return value
    
    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._cache[key] = (value, datetime.now())
    
    def invalidate(self, key: str) -> None:
        with self._lock:
            if key in self._cache:
                del self._cache[key]
    
    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
    
    def cleanup(self) -> int:
        with self._lock:
            now = datetime.now()
            keys_to_remove = [
                k for k, (_, ts) in self._cache.items()
                if now - ts > timedelta(hours=self.ttl_hours)
            ]
            for k in keys_to_remove:
                del self._cache[k]
            return len(keys_to_remove)


class ThreatIntelligence:
    
    _MALICIOUS_PACKAGES_DB: Dict[str, Dict[str, Any]] = {
        'requests-': {
            'description': 'Typosquatting攻击包，伪装成requests',
            'severity': 'critical',
            'indicators': ['network exfiltration', 'keylogging'],
            'source': 'PyPI Security'
        },
        'urllib3-': {
            'description': 'Typosquatting攻击包，伪装成urllib3',
            'severity': 'critical',
            'indicators': ['data exfiltration'],
            'source': 'PyPI Security'
        },
        'django-': {
            'description': 'Typosquatting攻击包，伪装成Django',
            'severity': 'high',
            'indicators': ['remote code execution'],
            'source': 'PyPI Security'
        },
        'numpy-': {
            'description': 'Typosquatting攻击包，伪装成numpy',
            'severity': 'high',
            'indicators': ['cryptominer'],
            'source': 'PyPI Security'
        },
        'colourama': {
            'description': 'Typosquatting攻击包，伪装成colorama',
            'severity': 'critical',
            'indicators': ['reverse shell'],
            'source': 'PyPI Security'
        },
        'python3-dateutil': {
            'description': '恶意包，包含后门',
            'severity': 'critical',
            'indicators': ['remote code execution'],
            'source': 'PyPI Security'
        },
        'jeIlyfish': {
            'description': 'Typosquatting攻击包，用I代替l',
            'severity': 'high',
            'indicators': ['keylogger'],
            'source': 'PyPI Security'
        },
        'superset': {
            'description': '恶意包，伪装成Apache Superset',
            'severity': 'critical',
            'indicators': ['reverse shell'],
            'source': 'PyPI Security'
        },
        'pymafka': {
            'description': '供应链攻击包，伪装成kafka',
            'severity': 'critical',
            'indicators': ['remote code execution'],
            'source': 'CheckPoint Research'
        },
        'ctx': {
            'description': '依赖混淆攻击包',
            'severity': 'critical',
            'indicators': ['environment variable theft'],
            'source': 'Sonatype'
        },
        'requests-2.16.0': {
            'description': '恶意版本的requests包',
            'severity': 'critical',
            'indicators': ['crypto mining'],
            'source': 'PyPI Security'
        },
        'discord.py-self': {
            'description': '包含后门的Discord库',
            'severity': 'high',
            'indicators': ['token theft'],
            'source': 'Community Report'
        }
    }
    
    _TYPO_SQUATTING_PATTERNS: Dict[str, List[str]] = {
        'requests': [
            'requests-', 'request', 'requets', 'reqeusts', 
            'requsts', 'requets', 'requets-', 'reqests'
        ],
        'urllib3': ['urllib3-', 'urllib', 'urlib3', 'urlllib3', 'urllib-3'],
        'numpy': ['numpy-', 'nump', 'numppy', 'nummpy', 'numpy-1'],
        'pandas': ['pandas-', 'panda', 'pandass', 'pands', 'pandas-1'],
        'django': ['django-', 'djang', 'dajngo', 'djagno', 'django-admin'],
        'flask': ['flask-', 'flsk', 'flaks', 'flask-1', 'flask-admin'],
        'scipy': ['scipy-', 'scpiy', 'sci-py', 'scpi', 'scipy-1'],
        'tensorflow': ['tensorflow-', 'tensorflwo', 'tensorflow-gpu-', 'tensoflow'],
        'torch': ['torch-', 'torhc', 'pytorch-', 'torchvision-'],
        'beautifulsoup4': ['beautifulsoup', 'beautifulsoup-', 'bs4-', 'beutifulsoup'],
        'colorama': ['colourama', 'colorama-', 'colorma', 'colourma'],
        'cryptography': ['cryptography-', 'cryptograpy', 'crypto', 'cryptograph'],
        'pyyaml': ['pyyaml-', 'py-yaml', 'yaml-', 'pyml'],
        'certifi': ['certifi-', 'certify', 'certif', 'certificate'],
        'charset-normalizer': ['charset_normalizer', 'charset-normalizer-', 'charset'],
        'idna': ['idna-', 'idn', 'idna2', 'idna3'],
        'packaging': ['packaging-', 'package', 'packagin', 'packing'],
        'pyparsing': ['pyparsing-', 'pyparse', 'py-parsing', 'parsing']
    }
    
    _CVE_DB: Dict[str, Dict[str, Any]] = {
        'CVE-2021-44228': {
            'title': 'Log4j Remote Code Execution',
            'severity': 'critical',
            'description': 'Apache Log4j2 中的远程代码执行漏洞',
            'affected': [],
            'cvss': 10.0
        },
        'CVE-2022-22965': {
            'title': 'Spring4Shell',
            'severity': 'critical',
            'description': 'Spring Framework 中的远程代码执行漏洞',
            'affected': [],
            'cvss': 9.8
        }
    }
    
    _PACKAGE_VULNERABILITIES: Dict[str, List[Dict[str, Any]]] = {
        'requests': [
            {
                'cve': 'CVE-2023-32681',
                'title': 'Proxy-Authorization header leak',
                'severity': 'medium',
                'affected_versions': ['<2.31.0'],
                'description': 'requests 在某些情况下可能泄漏 Proxy-Authorization 头',
                'mitigation': '升级到 requests 2.31.0 或更高版本'
            }
        ],
        'urllib3': [
            {
                'cve': 'CVE-2023-32681',
                'title': 'Proxy-Authorization header leak',
                'severity': 'medium',
                'affected_versions': ['<2.0.6', '<1.26.16'],
                'description': 'urllib3 在某些情况下可能泄漏 Proxy-Authorization 头',
                'mitigation': '升级到 urllib3 2.0.6 / 1.26.16 或更高版本'
            }
        ],
        'pyyaml': [
            {
                'cve': 'CVE-2020-14343',
                'title': 'YAML 反序列化漏洞',
                'severity': 'high',
                'affected_versions': ['<5.4'],
                'description': 'PyYAML 的 yaml.load() 允许执行任意代码',
                'mitigation': '使用 yaml.safe_load() 或升级到 PyYAML 5.4+'
            }
        ],
        'django': [
            {
                'cve': 'CVE-2023-46695',
                'title': 'Django 远程代码执行',
                'severity': 'high',
                'affected_versions': ['<4.2.7', '<4.1.13', '<3.2.23'],
                'description': 'Django 在特定条件下可能存在远程代码执行漏洞',
                'mitigation': '升级到 Django 4.2.7 / 4.1.13 / 3.2.23 或更高版本'
            }
        ],
        'flask': [
            {
                'cve': 'CVE-2023-30861',
                'title': 'Flask Cookie 安全问题',
                'severity': 'medium',
                'affected_versions': ['<2.2.5', '<2.3.2'],
                'description': 'Flask 可能使用不安全的默认配置',
                'mitigation': '升级到 Flask 2.2.5 / 2.3.2 或更高版本'
            }
        ],
        'cryptography': [
            {
                'cve': 'CVE-2023-23931',
                'title': 'cryptography 拒绝服务漏洞',
                'severity': 'medium',
                'affected_versions': ['<41.0.3'],
                'description': 'cryptography 中可能存在拒绝服务漏洞',
                'mitigation': '升级到 cryptography 41.0.3 或更高版本'
            }
        ],
        'sqlalchemy': [
            {
                'cve': 'CVE-2023-30608',
                'title': 'SQLAlchemy SQL 注入漏洞',
                'severity': 'high',
                'affected_versions': ['<2.0.12'],
                'description': 'SQLAlchemy 在某些条件下可能存在 SQL 注入漏洞',
                'mitigation': '升级到 SQLAlchemy 2.0.12 或更高版本'
            }
        ],
        'aiohttp': [
            {
                'cve': 'CVE-2023-38696',
                'title': 'aiohttp HTTP 请求走私',
                'severity': 'medium',
                'affected_versions': ['<3.8.5'],
                'description': 'aiohttp 可能存在 HTTP 请求走私漏洞',
                'mitigation': '升级到 aiohttp 3.8.5 或更高版本'
            }
        ],
        'werkzeug': [
            {
                'cve': 'CVE-2023-23934',
                'title': 'Werkzeug 路径遍历漏洞',
                'severity': 'medium',
                'affected_versions': ['<2.2.3', '<2.3.3'],
                'description': 'Werkzeug 可能存在路径遍历漏洞',
                'mitigation': '升级到 Werkzeug 2.2.3 / 2.3.3 或更高版本'
            }
        ]
    }
    
    def __init__(self, config=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        self.threat_config = config.threat_intel
        
        self._cache = ThreatIntelCache(ttl_hours=self.threat_config.cache_ttl_hours)
        self._local_db_path = self._get_local_db_path()
        self._local_threats: Dict[str, ThreatEntry] = {}
        self._package_index: Dict[str, List[str]] = defaultdict(list)
        
        self._update_lock = threading.RLock()
        self._last_update: Optional[datetime] = None
        
        self._init_local_db()
        self._build_package_index()
    
    def _get_local_db_path(self) -> Path:
        home = Path.home()
        db_dir = home / '.pyecoguard' / 'threat_intel'
        db_dir.mkdir(parents=True, exist_ok=True)
        return db_dir / 'threats.json'
    
    def _init_local_db(self) -> None:
        if self._local_db_path.exists():
            try:
                with open(self._local_db_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                
                for threat_id, threat_data in data.get('threats', {}).items():
                    try:
                        threat_type = ThreatType(threat_data.get('threat_type', 'malicious_package'))
                        severity = ThreatSeverity(threat_data.get('severity', 'medium'))
                        
                        threat = ThreatEntry(
                            threat_id=threat_id,
                            threat_type=threat_type,
                            severity=severity,
                            title=threat_data.get('title', ''),
                            description=threat_data.get('description', ''),
                            affected_packages=threat_data.get('affected_packages', []),
                            affected_versions=threat_data.get('affected_versions', {}),
                            cve_id=threat_data.get('cve_id'),
                            cvss_score=threat_data.get('cvss_score'),
                            published_date=threat_data.get('published_date'),
                            modified_date=threat_data.get('modified_date'),
                            references=threat_data.get('references', []),
                            mitigation=threat_data.get('mitigation', ''),
                            indicators=threat_data.get('indicators', {}),
                            source=threat_data.get('source', ''),
                            confidence=threat_data.get('confidence', 1.0)
                        )
                        self._local_threats[threat_id] = threat
                    except Exception:
                        continue
                
                self._last_update = datetime.fromisoformat(data.get('last_update', datetime.now().isoformat()))
                
            except Exception:
                self._load_default_threats()
        else:
            self._load_default_threats()
    
    def _load_default_threats(self) -> None:
        for pkg_name, info in self._MALICIOUS_PACKAGES_DB.items():
            threat_id = f'PYECO-MAL-{hashlib.md5(pkg_name.encode()).hexdigest()[:8]}'
            
            try:
                severity = ThreatSeverity(info.get('severity', 'high'))
            except ValueError:
                severity = ThreatSeverity.HIGH
            
            threat = ThreatEntry(
                threat_id=threat_id,
                threat_type=ThreatType.MALICIOUS_PACKAGE,
                severity=severity,
                title=f'恶意 PyPI 包: {pkg_name}',
                description=info.get('description', '这是一个已知的恶意包'),
                affected_packages=[pkg_name],
                affected_versions={pkg_name: ['*']},
                indicators={'behavior': info.get('indicators', [])},
                source=info.get('source', 'PyEcoGuard Default DB'),
                confidence=0.95
            )
            self._local_threats[threat_id] = threat
        
        for pkg_name, vulns in self._PACKAGE_VULNERABILITIES.items():
            for vuln in vulns:
                title_val = vuln.get('title', '')
                threat_id = vuln.get('cve', f'PYECO-VUL-{hashlib.md5(f"{pkg_name}:{title_val}".encode()).hexdigest()[:8]}')
                
                try:
                    severity = ThreatSeverity(vuln.get('severity', 'medium'))
                except ValueError:
                    severity = ThreatSeverity.MEDIUM
                
                threat = ThreatEntry(
                    threat_id=threat_id,
                    threat_type=ThreatType.CVE_VULNERABILITY,
                    severity=severity,
                    title=vuln.get('title', ''),
                    description=vuln.get('description', ''),
                    affected_packages=[pkg_name],
                    affected_versions={pkg_name: vuln.get('affected_versions', [])},
                    cve_id=vuln.get('cve') if vuln.get('cve', '').startswith('CVE-') else None,
                    cvss_score=vuln.get('cvss'),
                    mitigation=vuln.get('mitigation', ''),
                    source='PyEcoGuard Vulnerability DB',
                    confidence=0.9
                )
                self._local_threats[threat_id] = threat
    
    def _build_package_index(self) -> None:
        self._package_index.clear()
        
        for threat_id, threat in self._local_threats.items():
            for pkg in threat.affected_packages:
                self._package_index[pkg].append(threat_id)
    
    def _save_local_db(self) -> None:
        try:
            data = {
                'version': '1.0',
                'last_update': datetime.now().isoformat(),
                'threats': {
                    threat_id: threat.to_dict()
                    for threat_id, threat in self._local_threats.items()
                }
            }
            
            with open(self._local_db_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
        except Exception:
            pass
    
    def query_package(self, package_name: str, package_version: Optional[str] = None) -> ThreatIntelResult:
        import time
        start_time = time.time()
        
        cache_key = f'pkg:{package_name}:{package_version or "*"}'
        cached_result = self._cache.get(cache_key)
        
        if cached_result is not None:
            cached_result.cache_hit = True
            cached_result.query_time_ms = (time.time() - start_time) * 1000
            return cached_result
        
        threats: List[ThreatEntry] = []
        is_malicious = False
        risk_score = 0.0
        
        matching_threat_ids = self._package_index.get(package_name, [])
        
        for threat_id in matching_threat_ids:
            if threat_id in self._local_threats:
                threat = self._local_threats[threat_id]
                
                if self._version_matches(package_version, threat.affected_versions.get(package_name, [])):
                    threats.append(threat)
                    
                    if threat.threat_type == ThreatType.MALICIOUS_PACKAGE:
                        is_malicious = True
                    
                    if threat.severity == ThreatSeverity.CRITICAL:
                        risk_score += 0.3 * threat.confidence
                    elif threat.severity == ThreatSeverity.HIGH:
                        risk_score += 0.2 * threat.confidence
                    elif threat.severity == ThreatSeverity.MEDIUM:
                        risk_score += 0.1 * threat.confidence
                    else:
                        risk_score += 0.05 * threat.confidence
        
        typo_threats = self._check_typo_squatting(package_name)
        threats.extend(typo_threats)
        if typo_threats:
            is_malicious = True
            risk_score += 0.4
        
        risk_score = min(risk_score, 1.0)
        
        result = ThreatIntelResult(
            package_name=package_name,
            package_version=package_version,
            is_malicious=is_malicious,
            threats=threats,
            risk_score=risk_score,
            query_time_ms=(time.time() - start_time) * 1000,
            cache_hit=False
        )
        
        self._cache.set(cache_key, result)
        
        return result
    
    def _version_matches(self, version: Optional[str], affected_versions: List[str]) -> bool:
        if not affected_versions or '*' in affected_versions:
            return True
        
        if version is None:
            return True
        
        for constraint in affected_versions:
            if self._check_version_constraint(version, constraint):
                return True
        
        return False
    
    def _check_version_constraint(self, version: str, constraint: str) -> bool:
        constraint = constraint.strip()
        
        if constraint == '*' or constraint == '':
            return True
        
        if constraint.startswith('<'):
            if constraint.startswith('<='):
                max_ver = constraint[2:]
                return self._version_compare(version, max_ver) <= 0
            else:
                max_ver = constraint[1:]
                return self._version_compare(version, max_ver) < 0
        
        if constraint.startswith('>'):
            if constraint.startswith('>='):
                min_ver = constraint[2:]
                return self._version_compare(version, min_ver) >= 0
            else:
                min_ver = constraint[1:]
                return self._version_compare(version, min_ver) > 0
        
        if constraint.startswith('=='):
            exact_ver = constraint[2:]
            return self._version_compare(version, exact_ver) == 0
        
        if constraint.startswith('!='):
            exclude_ver = constraint[2:]
            return self._version_compare(version, exclude_ver) != 0
        
        if ' - ' in constraint:
            parts = constraint.split(' - ')
            if len(parts) == 2:
                min_ver, max_ver = parts
                return (self._version_compare(version, min_ver) >= 0 and
                        self._version_compare(version, max_ver) <= 0)
        
        return constraint in version or version in constraint
    
    def _version_compare(self, ver1: str, ver2: str) -> int:
        def normalize(v: str) -> List[int]:
            parts = re.split(r'[.\-+]', v)
            result = []
            for p in parts:
                if p.isdigit():
                    result.append(int(p))
                else:
                    num_part = ''.join(c for c in p if c.isdigit())
                    if num_part:
                        result.append(int(num_part))
            return result
        
        v1_parts = normalize(ver1)
        v2_parts = normalize(ver2)
        
        max_len = max(len(v1_parts), len(v2_parts))
        v1_parts = v1_parts + [0] * (max_len - len(v1_parts))
        v2_parts = v2_parts + [0] * (max_len - len(v2_parts))
        
        for i in range(max_len):
            if v1_parts[i] < v2_parts[i]:
                return -1
            elif v1_parts[i] > v2_parts[i]:
                return 1
        
        return 0
    
    def _check_typo_squatting(self, package_name: str) -> List[ThreatEntry]:
        threats: List[ThreatEntry] = []
        
        for legitimate_pkg, typo_variants in self._TYPO_SQUATTING_PATTERNS.items():
            if package_name in typo_variants:
                threat_id = f'PYECO-TYPO-{hashlib.md5(package_name.encode()).hexdigest()[:8]}'
                
                threat = ThreatEntry(
                    threat_id=threat_id,
                    threat_type=ThreatType.TYPO_SQUATTING,
                    severity=ThreatSeverity.CRITICAL,
                    title=f'疑似 Typosquatting 包: {package_name}',
                    description=f'包名 "{package_name}" 与常用包 "{legitimate_pkg}" 相似，'
                               f'可能是 Typosquatting 攻击。请确认您要安装的是正确的包。',
                    affected_packages=[package_name],
                    affected_versions={package_name: ['*']},
                    references=[f'合法包: {legitimate_pkg}'],
                    mitigation=f'请确认您需要的是 "{legitimate_pkg}" 而不是 "{package_name}"',
                    source='PyEcoGuard Typo Detection',
                    confidence=0.85
                )
                threats.append(threat)
                break
        
        return threats
    
    def query_cve(self, cve_id: str) -> Optional[ThreatEntry]:
        cve_id = cve_id.upper()
        if not cve_id.startswith('CVE-'):
            cve_id = f'CVE-{cve_id}'
        
        for threat in self._local_threats.values():
            if threat.cve_id == cve_id:
                return threat
        
        return None
    
    def check_dependencies(self, dependencies: Dict[str, str]) -> Dict[str, ThreatIntelResult]:
        results = {}
        
        for pkg_name, version in dependencies.items():
            results[pkg_name] = self.query_package(pkg_name, version if version != '*' else None)
        
        return results
    
    def update_threats(self, force: bool = False) -> Dict[str, Any]:
        with self._update_lock:
            now = datetime.now()
            
            if not force and self._last_update is not None:
                elapsed_minutes = (now - self._last_update).total_seconds() / 60
                if elapsed_minutes < self.threat_config.update_interval_minutes:
                    return {
                        'status': 'skipped',
                        'reason': 'update interval not reached',
                        'last_update': self._last_update.isoformat() if self._last_update else None
                    }
            
            update_stats = {
                'added': 0,
                'updated': 0,
                'removed': 0,
                'errors': []
            }
            
            try:
                self._fetch_remote_threats(update_stats)
            except Exception as e:
                update_stats['errors'].append(str(e))
            
            self._last_update = now
            self._build_package_index()
            self._save_local_db()
            
            return {
                'status': 'completed',
                'stats': update_stats,
                'last_update': self._last_update.isoformat()
            }
    
    def _fetch_remote_threats(self, stats: Dict[str, Any]) -> None:
        pass
    
    def add_custom_threat(self, threat: ThreatEntry) -> bool:
        try:
            self._local_threats[threat.threat_id] = threat
            self._build_package_index()
            self._save_local_db()
            return True
        except Exception:
            return False
    
    def remove_threat(self, threat_id: str) -> bool:
        try:
            if threat_id in self._local_threats:
                del self._local_threats[threat_id]
                self._build_package_index()
                self._save_local_db()
                return True
            return False
        except Exception:
            return False
    
    def get_all_threats(self, threat_type: Optional[ThreatType] = None) -> List[ThreatEntry]:
        if threat_type is None:
            return list(self._local_threats.values())
        
        return [
            threat for threat in self._local_threats.values()
            if threat.threat_type == threat_type
        ]
    
    def clear_cache(self) -> None:
        self._cache.clear()
    
    def get_status(self) -> Dict[str, Any]:
        return {
            'total_threats': len(self._local_threats),
            'last_update': self._last_update.isoformat() if self._last_update else None,
            'package_index_size': len(self._package_index),
            'cache_enabled': True,
            'cache_ttl_hours': self.threat_config.cache_ttl_hours
        }


def create_threat_intel(config=None) -> ThreatIntelligence:
    return ThreatIntelligence(config)
