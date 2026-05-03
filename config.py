"""
PyEcoGuard - Python生态智能卫士
配置管理模块
"""

import os
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from pathlib import Path


@dataclass
class SecurityConfig:
    enabled_checks: List[str] = field(default_factory=lambda: [
        'command_injection',
        'sql_injection',
        'xss_vulnerabilities',
        'insecure_randomness',
        'hardcoded_secrets',
        'insecure_file_permissions',
        'unsafe_deserialization',
        'weak_cryptography'
    ])
    max_depth: int = 5
    excluded_dirs: List[str] = field(default_factory=lambda: [
        '__pycache__', 'venv', '.git', 'node_modules'
    ])
    excluded_files: List[str] = field(default_factory=lambda: [
        'test_*.py', '*_test.py', 'setup.py', 'conftest.py'
    ])


@dataclass
class NLPConfig:
    model_name: str = 'distilbert-base-uncased-finetuned-sst-2-english'
    confidence_threshold: float = 0.7
    intent_categories: List[str] = field(default_factory=lambda: [
        'data_processing',
        'network_communication',
        'file_operations',
        'cryptographic_operations',
        'system_calls',
        'malicious_behavior'
    ])
    cache_dir: Optional[str] = None
    use_gpu: bool = False


@dataclass
class ThreatIntelConfig:
    update_interval_minutes: int = 60
    threat_feeds: List[str] = field(default_factory=lambda: [
        'pypi_malicious_packages',
        'nvd_vulnerabilities',
        'security_announcements'
    ])
    cache_ttl_hours: int = 24
    api_keys: Dict[str, str] = field(default_factory=dict)


@dataclass
class SupplyChainConfig:
    check_pypi_malicious: bool = True
    verify_package_signatures: bool = True
    check_dependency_confusion: bool = True
    scan_transitive_dependencies: bool = True
    max_dependency_depth: int = 3
    suspicious_package_names: List[str] = field(default_factory=lambda: [
        'requests-', 'urllib-', 'crypto-', 'ssl-', 'pip-'
    ])


@dataclass
class RefactorConfig:
    pep8_enabled: bool = True
    security_optimizations: bool = True
    max_line_length: int = 120
    auto_fix: bool = False
    suggestion_level: str = 'medium'
    ignore_rules: List[str] = field(default_factory=list)


@dataclass
class PyEcoGuardConfig:
    project_name: str = 'PyEcoGuard'
    version: str = '1.0.0'
    log_level: str = 'INFO'
    output_format: str = 'text'
    
    security: SecurityConfig = field(default_factory=SecurityConfig)
    nlp: NLPConfig = field(default_factory=NLPConfig)
    threat_intel: ThreatIntelConfig = field(default_factory=ThreatIntelConfig)
    supply_chain: SupplyChainConfig = field(default_factory=SupplyChainConfig)
    refactor: RefactorConfig = field(default_factory=RefactorConfig)
    
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    @classmethod
    def load_from_file(cls, config_path: Optional[str] = None) -> 'PyEcoGuardConfig':
        if config_path is None:
            config_path = os.environ.get(
                'PYECOGUARD_CONFIG',
                '~/.pyecoguard/config.json'
            )
        config_path = Path(config_path).expanduser()
        
        if config_path.exists():
            import json
            with open(config_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return cls.from_dict(data)
        
        return cls()
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'PyEcoGuardConfig':
        config = cls()
        
        if 'security' in data:
            for key, value in data['security'].items():
                if hasattr(config.security, key):
                    setattr(config.security, key, value)
        
        if 'nlp' in data:
            for key, value in data['nlp'].items():
                if hasattr(config.nlp, key):
                    setattr(config.nlp, key, value)
        
        if 'threat_intel' in data:
            for key, value in data['threat_intel'].items():
                if hasattr(config.threat_intel, key):
                    setattr(config.threat_intel, key, value)
        
        if 'supply_chain' in data:
            for key, value in data['supply_chain'].items():
                if hasattr(config.supply_chain, key):
                    setattr(config.supply_chain, key, value)
        
        if 'refactor' in data:
            for key, value in data['refactor'].items():
                if hasattr(config.refactor, key):
                    setattr(config.refactor, key, value)
        
        return config
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'project_name': self.project_name,
            'version': self.version,
            'log_level': self.log_level,
            'output_format': self.output_format,
            'security': {
                'enabled_checks': self.security.enabled_checks,
                'max_depth': self.security.max_depth,
                'excluded_dirs': self.security.excluded_dirs,
                'excluded_files': self.security.excluded_files
            },
            'nlp': {
                'model_name': self.nlp.model_name,
                'confidence_threshold': self.nlp.confidence_threshold,
                'intent_categories': self.nlp.intent_categories,
                'cache_dir': self.nlp.cache_dir,
                'use_gpu': self.nlp.use_gpu
            },
            'threat_intel': {
                'update_interval_minutes': self.threat_intel.update_interval_minutes,
                'threat_feeds': self.threat_intel.threat_feeds,
                'cache_ttl_hours': self.threat_intel.cache_ttl_hours
            },
            'supply_chain': {
                'check_pypi_malicious': self.supply_chain.check_pypi_malicious,
                'verify_package_signatures': self.supply_chain.verify_package_signatures,
                'check_dependency_confusion': self.supply_chain.check_dependency_confusion,
                'scan_transitive_dependencies': self.supply_chain.scan_transitive_dependencies,
                'max_dependency_depth': self.supply_chain.max_dependency_depth,
                'suspicious_package_names': self.supply_chain.suspicious_package_names
            },
            'refactor': {
                'pep8_enabled': self.refactor.pep8_enabled,
                'security_optimizations': self.refactor.security_optimizations,
                'max_line_length': self.refactor.max_line_length,
                'auto_fix': self.refactor.auto_fix,
                'suggestion_level': self.refactor.suggestion_level,
                'ignore_rules': self.refactor.ignore_rules
            }
        }
    
    def save_to_file(self, config_path: Optional[str] = None) -> None:
        if config_path is None:
            config_path = '~/.pyecoguard/config.json'
        config_path = Path(config_path).expanduser()
        config_path.parent.mkdir(parents=True, exist_ok=True)
        
        import json
        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)


def get_config() -> PyEcoGuardConfig:
    if PyEcoGuardConfig._instance is None:
        return PyEcoGuardConfig.load_from_file()
    return PyEcoGuardConfig._instance
