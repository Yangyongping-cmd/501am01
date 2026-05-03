"""
PyEcoGuard - Python生态智能卫士
RASP（运行时应用程序自我保护）模块
实现对依赖包安装行为的实时监控、白名单校验、可疑行为检测与自动阻断
"""

import os
import sys
import re
import threading
import traceback
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Set, Tuple, Callable
from dataclasses import dataclass, field, asdict
from collections import defaultdict
from enum import Enum
from functools import wraps
from contextlib import contextmanager
from abc import ABC, abstractmethod


class RASPMode(Enum):
    MONITOR = 'monitor'
    BLOCK = 'block'
    LEARN = 'learn'


class OperationType(Enum):
    FILE_READ = 'file_read'
    FILE_WRITE = 'file_write'
    FILE_DELETE = 'file_delete'
    NETWORK_CONNECT = 'network_connect'
    NETWORK_SEND = 'network_send'
    NETWORK_RECV = 'network_recv'
    PROCESS_CREATE = 'process_create'
    PROCESS_KILL = 'process_kill'
    CODE_EXECUTE = 'code_execute'
    DYNAMIC_IMPORT = 'dynamic_import'
    ENVIRONMENT_ACCESS = 'environment_access'
    REGISTRY_ACCESS = 'registry_access'
    KEYBOARD_HOOK = 'keyboard_hook'
    SCREEN_CAPTURE = 'screen_capture'
    SUSPICIOUS_MODULE_LOAD = 'suspicious_module_load'


class BlockReason(Enum):
    WHITELIST_VIOLATION = 'whitelist_violation'
    BLACKLIST_MATCH = 'blacklist_match'
    SUSPICIOUS_BEHAVIOR = 'suspicious_behavior'
    SENSITIVE_ACCESS = 'sensitive_access'
    UNUSUAL_PATTERN = 'unusual_pattern'
    MALICIOUS_SIGNATURE = 'malicious_signature'


class AlertLevel(Enum):
    DEBUG = 'debug'
    INFO = 'info'
    WARNING = 'warning'
    CRITICAL = 'critical'
    EMERGENCY = 'emergency'


@dataclass
class RASPConfig:
    mode: RASPMode = RASPMode.MONITOR
    alert_level: AlertLevel = AlertLevel.WARNING
    enable_file_monitoring: bool = True
    enable_network_monitoring: bool = True
    enable_process_monitoring: bool = True
    enable_code_execution_monitoring: bool = True
    enable_import_monitoring: bool = True
    enable_environment_monitoring: bool = True
    
    sensitive_files: List[str] = field(default_factory=lambda: [
        r'/etc/passwd',
        r'/etc/shadow',
        r'/etc/sudoers',
        r'~\.ssh',
        r'~\.gnupg',
        r'~\.aws',
        r'~\.azure',
        r'~\.config/gcloud',
        r'C:\\Windows\\System32',
        r'C:\\Windows\\SysWOW64',
        r'C:\\Windows\\System32\\config\\SAM',
    ])
    
    sensitive_directories: List[str] = field(default_factory=lambda: [
        '/etc',
        '/root',
        '/home/*/.ssh',
        '/home/*/.gnupg',
        'C:\\Windows',
        'C:\\Program Files',
        'C:\\Program Files (x86)',
    ])
    
    whitelisted_packages: Set[str] = field(default_factory=lambda: {
        'pip', 'setuptools', 'wheel',
        'requests', 'urllib3', 'aiohttp', 'httpx',
        'numpy', 'pandas', 'scipy', 'scikit-learn',
        'django', 'flask', 'fastapi', 'tornado',
        'tensorflow', 'torch', 'transformers',
        'sqlalchemy', 'psycopg2', 'pymysql', 'sqlite3',
        'redis', 'celery', 'rq',
        'pytest', 'unittest', 'coverage',
        'black', 'flake8', 'mypy', 'isort',
        'pillow', 'matplotlib', 'seaborn', 'plotly',
        'cryptography', 'pyopenssl', 'paramiko',
        'boto3', 'google-api-python-client', 'azure-storage-blob',
        'python-dotenv', 'toml', 'pyyaml', 'json', 'csv',
        'logging', 'logging.config',
        'datetime', 'time', 'dateutil', 'pendulum', 'arrow',
        'pathlib', 'os', 'sys', 'shutil', 'tempfile',
        're', 'fnmatch', 'glob', 'pathlib',
        'collections', 'itertools', 'functools', 'operator',
        'math', 'statistics', 'random', 'secrets',
        'typing', 'dataclasses', 'attrs', 'pydantic',
        'abc', 'enum', 'copy', 'pickle', 'json',
        'threading', 'multiprocessing', 'concurrent', 'asyncio',
        'signal', 'atexit', 'contextlib',
        'hashlib', 'hmac', 'secrets', 'uuid',
        'base64', 'binascii', 'codecs', 'quopri', 'uu',
        'zlib', 'gzip', 'bz2', 'lzma', 'zipfile', 'tarfile',
        'configparser', 'argparse', 'optparse', 'getopt',
        'subprocess', 'shlex', 'platform', 'sysconfig',
        'traceback', 'linecache', 'inspect', 'dis',
        'warnings', 'weakref', 'gc',
        'socket', 'ssl', 'select', 'selectors', 'asyncio',
        'email', 'mailbox', 'smtplib', 'poplib', 'imaplib',
        'http', 'urllib', 'xmlrpc', 'ftplib',
        'html', 'xml', 'html.parser', 'xml.etree.ElementTree',
        'csv', 'configparser', 'netrc',
        'gettext', 'locale',
        'turtle', 'tty', 'termios', 'pty',
        'pdb', 'profile', 'cProfile', 'timeit', 'trace',
        'doctest', 'unittest', 'test',
        'distutils', 'ensurepip', 'venv', 'zipapp',
        'syslog', 'logging',
        'msvcrt', 'winreg', 'winsound', 'ntsecuritycon',
        'posix', 'pwd', 'grp', 'spwd', 'syslog',
        'resource', 'nis', 'fcntl', 'termios',
    })
    
    blacklisted_operations: Set[str] = field(default_factory=lambda: {
        'eval', 'exec', 'compile', '__import__',
        'os.system', 'os.popen', 'os.spawn', 'os.exec',
        'subprocess.Popen', 'subprocess.call', 'subprocess.run',
        'subprocess.check_output', 'subprocess.check_call',
        'ctypes.windll', 'ctypes.cdll', 'ctypes.oledll',
        'ctypes.WinDLL', 'ctypes.CDLL', 'ctypes.OleDLL',
        'ctypes.pythonapi',
        'winreg.OpenKey', 'winreg.CreateKey', 'winreg.DeleteKey',
        'winreg.SetValue', 'winreg.DeleteValue',
        'keylogger', 'keyboard', 'pynput.keyboard',
        'pyHook', 'pyhk', 'pykeyboard',
        'mss', 'PIL.ImageGrab', 'pyautogui.screenshot',
        'pyscreenshot', 'mss.mss',
        'miner', 'cryptonight', 'stratum', 'monero', 'bitcoin',
        'reverse_shell', 'bind_shell', 'connect_back',
    })
    
    suspicious_patterns: List[str] = field(default_factory=lambda: [
        r'socket\.socket.*AF_INET.*SOCK_STREAM.*connect',
        r'subprocess.*shell\s*=\s*True',
        r'eval\s*\(\s*__import__',
        r'exec\s*\(\s*compile',
        r'base64\.b64decode.*eval',
        r'base64\.b64decode.*exec',
        r'pickle\.loads.*__reduce__',
        r'__builtins__\s*\[\s*[\'"]eval[\'"]',
        r'globals\(\)\s*\[\s*[\'"]__import__[\'"]',
        r'getattr\s*\(\s*__builtins__',
        r'setattr\s*\(\s*__builtins__',
        r'delattr\s*\(\s*__builtins__',
        r'__class__\s*\.\s*__mro__',
        r'__subclasses__\s*\(\s*\)',
        r'__globals__\s*\[\s*[\'"]builtins[\'"]',
    ])
    
    alert_callbacks: List[Callable] = field(default_factory=list)
    block_callbacks: List[Callable] = field(default_factory=list)
    
    log_file: Optional[str] = None
    log_level: str = 'INFO'
    max_log_size: int = 10 * 1024 * 1024
    backup_count: int = 5


@dataclass
class RASPAlert:
    alert_id: str
    timestamp: str
    level: AlertLevel
    operation_type: OperationType
    message: str
    
    package_name: Optional[str] = None
    module_name: Optional[str] = None
    function_name: Optional[str] = None
    
    file_path: Optional[str] = None
    network_target: Optional[str] = None
    process_command: Optional[str] = None
    code_snippet: Optional[str] = None
    
    stack_trace: List[str] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    is_blocked: bool = False
    block_reason: Optional[BlockReason] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'alert_id': self.alert_id,
            'timestamp': self.timestamp,
            'level': self.level.value,
            'operation_type': self.operation_type.value,
            'message': self.message,
            'package_name': self.package_name,
            'module_name': self.module_name,
            'function_name': self.function_name,
            'file_path': self.file_path,
            'network_target': self.network_target,
            'process_command': self.process_command,
            'code_snippet': self.code_snippet,
            'stack_trace': self.stack_trace,
            'context': self.context,
            'is_blocked': self.is_blocked,
            'block_reason': self.block_reason.value if self.block_reason else None
        }


@dataclass
class RASPStatistics:
    start_time: datetime
    total_operations_monitored: int = 0
    total_alerts: int = 0
    total_blocks: int = 0
    
    operations_by_type: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    alerts_by_level: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    blocks_by_reason: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    
    packages_monitored: Set[str] = field(default_factory=set)
    suspicious_packages: Set[str] = field(default_factory=set)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'start_time': self.start_time.isoformat(),
            'total_operations_monitored': self.total_operations_monitored,
            'total_alerts': self.total_alerts,
            'total_blocks': self.total_blocks,
            'operations_by_type': dict(self.operations_by_type),
            'alerts_by_level': dict(self.alerts_by_level),
            'blocks_by_reason': dict(self.blocks_by_reason),
            'packages_monitored': list(self.packages_monitored),
            'suspicious_packages': list(self.suspicious_packages),
            'uptime_seconds': (datetime.now() - self.start_time).total_seconds()
        }


class RASPBlockedException(Exception):
    def __init__(self, reason: BlockReason, message: str, alert: RASPAlert):
        self.reason = reason
        self.message = message
        self.alert = alert
        super().__init__(f"RASP Blocked [{reason.value}]: {message}")


class BaseHook(ABC):
    def __init__(self, rasp_protector: 'RASPProtector'):
        self.rasp = rasp_protector
        self._original_functions: Dict[str, Any] = {}
        self._is_active = False
    
    @abstractmethod
    def install(self) -> bool:
        pass
    
    @abstractmethod
    def uninstall(self) -> bool:
        pass
    
    def _get_caller_package(self) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        stack = traceback.extract_stack()
        
        for frame in reversed(stack):
            filename = frame.filename
            
            if 'rasp_protector' in filename or __file__ in filename:
                continue
            
            if filename in [ '<stdin>', '<string>' ]:
                continue
            
            module_name = self._filename_to_module(filename)
            package_name = self._get_package_name(module_name)
            
            return package_name, module_name, filename
        
        return None, None, None
    
    def _filename_to_module(self, filename: str) -> str:
        for path in sys.path:
            if filename.startswith(path):
                relative = os.path.relpath(filename, path)
                module_name = relative.replace(os.sep, '.')
                if module_name.endswith('.py'):
                    module_name = module_name[:-3]
                return module_name
        
        return filename
    
    def _get_package_name(self, module_name: str) -> Optional[str]:
        if module_name is None:
            return None
        
        parts = module_name.split('.')
        if parts:
            return parts[0]
        return None


class FileAccessHook(BaseHook):
    
    SENSITIVE_FILE_PATTERNS = [
        re.compile(r'.*\.pem$', re.IGNORECASE),
        re.compile(r'.*\.key$', re.IGNORECASE),
        re.compile(r'.*\.crt$', re.IGNORECASE),
        re.compile(r'.*\.pub$', re.IGNORECASE),
        re.compile(r'.*id_rsa.*', re.IGNORECASE),
        re.compile(r'.*id_dsa.*', re.IGNORECASE),
        re.compile(r'.*id_ecdsa.*', re.IGNORECASE),
        re.compile(r'.*id_ed25519.*', re.IGNORECASE),
        re.compile(r'.*\.aws.*', re.IGNORECASE),
        re.compile(r'.*\.azure.*', re.IGNORECASE),
        re.compile(r'.*credentials.*', re.IGNORECASE),
        re.compile(r'.*secrets.*', re.IGNORECASE),
        re.compile(r'.*\.env.*', re.IGNORECASE),
        re.compile(r'.*passwd.*', re.IGNORECASE),
        re.compile(r'.*shadow.*', re.IGNORECASE),
        re.compile(r'.*sudoers.*', re.IGNORECASE),
    ]
    
    def install(self) -> bool:
        try:
            import builtins
            
            self._original_functions['open'] = builtins.open
            
            @wraps(builtins.open)
            def hooked_open(file, mode='r', buffering=-1, encoding=None, errors=None, newline=None, closefd=True, opener=None):
                package_name, module_name, filename = self._get_caller_package()
                
                file_str = str(file) if not isinstance(file, int) else f'fd:{file}'
                
                operation = OperationType.FILE_WRITE if 'w' in mode or 'a' in mode or '+' in mode else OperationType.FILE_READ
                
                should_block, reason = self._check_file_access(file_str, mode, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=operation,
                        reason=reason,
                        message=f"Blocked file access: {file_str} (mode: {mode})",
                        package_name=package_name,
                        module_name=module_name,
                        file_path=file_str,
                        context={'mode': mode}
                    )
                
                self.rasp._record_operation(operation, package_name)
                
                return self._original_functions['open'](file, mode, buffering, encoding, errors, newline, closefd, opener)
            
            builtins.open = hooked_open
            
            import io
            self._original_functions['io_open'] = io.open
            io.open = hooked_open
            
            self._is_active = True
            return True
            
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to install file access hook: {e}")
            return False
    
    def uninstall(self) -> bool:
        try:
            import builtins
            if 'open' in self._original_functions:
                builtins.open = self._original_functions['open']
            
            import io
            if 'io_open' in self._original_functions:
                io.open = self._original_functions['io_open']
            
            self._is_active = False
            return True
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to uninstall file access hook: {e}")
            return False
    
    def _check_file_access(self, file_path: str, mode: str, package_name: Optional[str]) -> Tuple[bool, Optional[BlockReason]]:
        if package_name and package_name in self.rasp.config.whitelisted_packages:
            return False, None
        
        file_path_lower = file_path.lower()
        
        for pattern in self.SENSITIVE_FILE_PATTERNS:
            if pattern.match(file_path_lower):
                return True, BlockReason.SENSITIVE_ACCESS
        
        for sensitive in self.rasp.config.sensitive_files:
            sensitive_lower = sensitive.lower()
            if sensitive_lower in file_path_lower:
                return True, BlockReason.SENSITIVE_ACCESS
        
        for sensitive_dir in self.rasp.config.sensitive_directories:
            sensitive_lower = sensitive_dir.lower()
            if file_path_lower.startswith(sensitive_lower):
                return True, BlockReason.SENSITIVE_ACCESS
        
        if 'w' in mode or 'a' in mode:
            if package_name and package_name not in self.rasp.learned_packages:
                if package_name not in self.rasp.config.whitelisted_packages:
                    pass
        
        return False, None


class NetworkAccessHook(BaseHook):
    
    def install(self) -> bool:
        try:
            import socket
            
            self._original_functions['socket_connect'] = socket.socket.connect
            
            @wraps(socket.socket.connect)
            def hooked_connect(self_socket, address):
                package_name, module_name, filename = self._get_caller_package()
                
                ip, port = address if len(address) == 2 else (address[0], address[1])
                
                should_block, reason = self._check_network_access(ip, port, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.NETWORK_CONNECT,
                        reason=reason,
                        message=f"Blocked network connection: {ip}:{port}",
                        package_name=package_name,
                        module_name=module_name,
                        network_target=f"{ip}:{port}",
                        context={'ip': ip, 'port': port}
                    )
                
                self.rasp._record_operation(OperationType.NETWORK_CONNECT, package_name)
                
                return self._original_functions['socket_connect'](self_socket, address)
            
            socket.socket.connect = hooked_connect
            
            if hasattr(socket.socket, 'connect_ex'):
                self._original_functions['socket_connect_ex'] = socket.socket.connect_ex
                
                @wraps(socket.socket.connect_ex)
                def hooked_connect_ex(self_socket, address):
                    package_name, module_name, filename = self._get_caller_package()
                    
                    ip, port = address if len(address) == 2 else (address[0], address[1])
                    
                    should_block, reason = self._check_network_access(ip, port, package_name)
                    
                    if should_block:
                        self.rasp._handle_block(
                            operation=OperationType.NETWORK_CONNECT,
                            reason=reason,
                            message=f"Blocked network connection: {ip}:{port}",
                            package_name=package_name,
                            module_name=module_name,
                            network_target=f"{ip}:{port}",
                            context={'ip': ip, 'port': port}
                        )
                    
                    self.rasp._record_operation(OperationType.NETWORK_CONNECT, package_name)
                    
                    return self._original_functions['socket_connect_ex'](self_socket, address)
                
                socket.socket.connect_ex = hooked_connect_ex
            
            self._is_active = True
            return True
            
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to install network access hook: {e}")
            return False
    
    def uninstall(self) -> bool:
        try:
            import socket
            
            if 'socket_connect' in self._original_functions:
                socket.socket.connect = self._original_functions['socket_connect']
            
            if 'socket_connect_ex' in self._original_functions:
                socket.socket.connect_ex = self._original_functions['socket_connect_ex']
            
            self._is_active = False
            return True
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to uninstall network access hook: {e}")
            return False
    
    def _check_network_access(self, ip: str, port: int, package_name: Optional[str]) -> Tuple[bool, Optional[BlockReason]]:
        if package_name and package_name in self.rasp.config.whitelisted_packages:
            return False, None
        
        suspicious_ports = {
            22: 'SSH',
            23: 'Telnet',
            3389: 'RDP',
            4444: 'Metasploit',
            5555: 'Common reverse shell',
            8080: 'Common proxy',
            8443: 'Common proxy',
            9001: 'Tor',
        }
        
        if port in suspicious_ports:
            if package_name and package_name not in self.rasp.learned_packages:
                pass
        
        private_ip_patterns = [
            re.compile(r'^10\.'),
            re.compile(r'^172\.(1[6-9]|2[0-9]|3[01])\.'),
            re.compile(r'^192\.168\.'),
            re.compile(r'^127\.'),
            re.compile(r'^::1$'),
            re.compile(r'^fc00:'),
            re.compile(r'^fe80:'),
        ]
        
        is_private = any(pattern.match(ip) for pattern in private_ip_patterns)
        
        if not is_private and package_name:
            if package_name not in self.rasp.config.whitelisted_packages:
                if package_name not in self.rasp.learned_packages:
                    pass
        
        return False, None


class ProcessHook(BaseHook):
    
    def install(self) -> bool:
        try:
            import subprocess
            
            self._original_functions['subprocess_Popen'] = subprocess.Popen
            
            @wraps(subprocess.Popen)
            def hooked_Popen(args, bufsize=-1, executable=None, stdin=None, stdout=None, stderr=None,
                           preexec_fn=None, close_fds=True, shell=False, cwd=None, env=None,
                           universal_newlines=None, startupinfo=None, creationflags=0,
                           restore_signals=True, start_new_session=False, pass_fds=(),
                           *, user=None, group=None, extra_groups=None,
                           encoding=None, errors=None, text=None):
                
                package_name, module_name, filename = self._get_caller_package()
                
                cmd_str = str(args) if isinstance(args, (list, tuple)) else args
                
                should_block, reason = self._check_process_creation(cmd_str, shell, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.PROCESS_CREATE,
                        reason=reason,
                        message=f"Blocked process creation: {cmd_str[:100]}",
                        package_name=package_name,
                        module_name=module_name,
                        process_command=cmd_str,
                        context={'shell': shell, 'args': args}
                    )
                
                self.rasp._record_operation(OperationType.PROCESS_CREATE, package_name)
                
                return self._original_functions['subprocess_Popen'](
                    args, bufsize, executable, stdin, stdout, stderr,
                    preexec_fn, close_fds, shell, cwd, env,
                    universal_newlines, startupinfo, creationflags,
                    restore_signals, start_new_session, pass_fds,
                    user=user, group=group, extra_groups=extra_groups,
                    encoding=encoding, errors=errors, text=text
                )
            
            subprocess.Popen = hooked_Popen
            
            for func_name in ['call', 'run', 'check_call', 'check_output']:
                if hasattr(subprocess, func_name):
                    original_func = getattr(subprocess, func_name)
                    self._original_functions[f'subprocess_{func_name}'] = original_func
                    
                    @wraps(original_func)
                    def make_hooked(orig_fn, name):
                        def hooked(*args, **kwargs):
                            package_name, module_name, filename = self._get_caller_package()
                            
                            cmd_str = str(args[0]) if args else 'unknown'
                            shell = kwargs.get('shell', False)
                            
                            should_block, reason = self._check_process_creation(cmd_str, shell, package_name)
                            
                            if should_block:
                                self.rasp._handle_block(
                                    operation=OperationType.PROCESS_CREATE,
                                    reason=reason,
                                    message=f"Blocked process {name}: {cmd_str[:100]}",
                                    package_name=package_name,
                                    module_name=module_name,
                                    process_command=cmd_str,
                                    context={'function': name, 'shell': shell}
                                )
                            
                            self.rasp._record_operation(OperationType.PROCESS_CREATE, package_name)
                            
                            return orig_fn(*args, **kwargs)
                        return hooked
                    
                    setattr(subprocess, func_name, make_hooked(original_func, func_name))
            
            self._install_os_system_hook()
            
            self._is_active = True
            return True
            
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to install process hook: {e}")
            return False
    
    def _install_os_system_hook(self) -> None:
        try:
            import os
            
            self._original_functions['os_system'] = os.system
            
            @wraps(os.system)
            def hooked_system(command):
                package_name, module_name, filename = self._get_caller_package()
                
                should_block, reason = self._check_process_creation(command, True, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.PROCESS_CREATE,
                        reason=reason,
                        message=f"Blocked os.system: {command[:100]}",
                        package_name=package_name,
                        module_name=module_name,
                        process_command=command,
                        context={'method': 'os.system'}
                    )
                
                self.rasp._record_operation(OperationType.PROCESS_CREATE, package_name)
                
                return self._original_functions['os_system'](command)
            
            os.system = hooked_system
            
            if hasattr(os, 'popen'):
                self._original_functions['os_popen'] = os.popen
                
                @wraps(os.popen)
                def hooked_popen(cmd, mode='r', buffering=-1):
                    package_name, module_name, filename = self._get_caller_package()
                    
                    should_block, reason = self._check_process_creation(cmd, True, package_name)
                    
                    if should_block:
                        self.rasp._handle_block(
                            operation=OperationType.PROCESS_CREATE,
                            reason=reason,
                            message=f"Blocked os.popen: {cmd[:100]}",
                            package_name=package_name,
                            module_name=module_name,
                            process_command=cmd,
                            context={'method': 'os.popen'}
                        )
                    
                    self.rasp._record_operation(OperationType.PROCESS_CREATE, package_name)
                    
                    return self._original_functions['os_popen'](cmd, mode, buffering)
                
                os.popen = hooked_popen
                
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to install os.system hook: {e}")
    
    def uninstall(self) -> bool:
        try:
            import subprocess
            import os
            
            if 'subprocess_Popen' in self._original_functions:
                subprocess.Popen = self._original_functions['subprocess_Popen']
            
            for func_name in ['call', 'run', 'check_call', 'check_output']:
                key = f'subprocess_{func_name}'
                if key in self._original_functions and hasattr(subprocess, func_name):
                    setattr(subprocess, func_name, self._original_functions[key])
            
            if 'os_system' in self._original_functions:
                os.system = self._original_functions['os_system']
            
            if 'os_popen' in self._original_functions and hasattr(os, 'popen'):
                os.popen = self._original_functions['os_popen']
            
            self._is_active = False
            return True
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to uninstall process hook: {e}")
            return False
    
    def _check_process_creation(self, command: str, shell: bool, package_name: Optional[str]) -> Tuple[bool, Optional[BlockReason]]:
        if package_name and package_name in self.rasp.config.whitelisted_packages:
            return False, None
        
        cmd_lower = str(command).lower()
        
        dangerous_commands = [
            'rm -rf /',
            'rm -rf ~',
            'chmod 777',
            'chmod -R 777',
            ':(){ :|:& };:',
            'mkfs',
            'dd if=',
            'shred',
            'curl | bash',
            'wget | bash',
            'curl | sh',
            'wget | sh',
            'base64 -d | bash',
            'base64 -d | sh',
            'nc -e',
            'nc -c',
            'netcat -e',
            'telnet',
            'ssh -o StrictHostKeyChecking=no',
            'sudo ',
            'pkexec ',
            'gksudo ',
            'kdesu ',
        ]
        
        for dangerous in dangerous_commands:
            if dangerous.lower() in cmd_lower:
                return True, BlockReason.SUSPICIOUS_BEHAVIOR
        
        if shell:
            if package_name and package_name not in self.rasp.config.whitelisted_packages:
                if package_name not in self.rasp.learned_packages:
                    pass
        
        suspicious_patterns = [
            r'&&\s*curl',
            r'&&\s*wget',
            r'\|\s*bash',
            r'\|\s*sh',
            r'eval\s*\$\(',
            r'exec\s*\$\(',
            r'\$\(.*base64',
            r'\$\(.*curl',
            r'\$\(.*wget',
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, cmd_lower):
                return True, BlockReason.MALICIOUS_SIGNATURE
        
        return False, None


class CodeExecutionHook(BaseHook):
    
    def install(self) -> bool:
        try:
            import builtins
            
            self._original_functions['eval'] = builtins.eval
            
            @wraps(builtins.eval)
            def hooked_eval(expression, globals=None, locals=None):
                package_name, module_name, filename = self._get_caller_package()
                
                expr_str = str(expression)[:100] if not callable(expression) else '<callable>'
                
                should_block, reason = self._check_code_execution(expr_str, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.CODE_EXECUTE,
                        reason=reason,
                        message=f"Blocked eval(): {expr_str}",
                        package_name=package_name,
                        module_name=module_name,
                        code_snippet=expr_str,
                        context={'type': 'eval'}
                    )
                
                self.rasp._record_operation(OperationType.CODE_EXECUTE, package_name)
                
                return self._original_functions['eval'](expression, globals, locals)
            
            builtins.eval = hooked_eval
            
            self._original_functions['exec'] = builtins.exec
            
            @wraps(builtins.exec)
            def hooked_exec(object, globals=None, locals=None, *, closure=None):
                package_name, module_name, filename = self._get_caller_package()
                
                code_str = str(object)[:100] if not callable(object) else '<callable>'
                
                should_block, reason = self._check_code_execution(code_str, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.CODE_EXECUTE,
                        reason=reason,
                        message=f"Blocked exec(): {code_str}",
                        package_name=package_name,
                        module_name=module_name,
                        code_snippet=code_str,
                        context={'type': 'exec'}
                    )
                
                self.rasp._record_operation(OperationType.CODE_EXECUTE, package_name)
                
                if closure is not None:
                    return self._original_functions['exec'](object, globals, locals, closure=closure)
                return self._original_functions['exec'](object, globals, locals)
            
            builtins.exec = hooked_exec
            
            self._original_functions['compile'] = builtins.compile
            
            @wraps(builtins.compile)
            def hooked_compile(source, filename, mode, flags=0, dont_inherit=False, optimize=-1):
                package_name, module_name, src_filename = self._get_caller_package()
                
                source_str = str(source)[:100] if isinstance(source, str) else '<code object>'
                
                should_block, reason = self._check_code_execution(source_str, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.CODE_EXECUTE,
                        reason=reason,
                        message=f"Blocked compile(): {source_str}",
                        package_name=package_name,
                        module_name=module_name,
                        code_snippet=source_str,
                        context={'type': 'compile', 'filename': filename, 'mode': mode}
                    )
                
                self.rasp._record_operation(OperationType.CODE_EXECUTE, package_name)
                
                return self._original_functions['compile'](source, filename, mode, flags, dont_inherit, optimize)
            
            builtins.compile = hooked_compile
            
            self._install_import_hook()
            
            self._is_active = True
            return True
            
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to install code execution hook: {e}")
            return False
    
    def _install_import_hook(self) -> None:
        try:
            import builtins
            
            self._original_functions['__import__'] = builtins.__import__
            
            @wraps(builtins.__import__)
            def hooked___import__(name, globals=None, locals=None, fromlist=(), level=0):
                package_name, module_name, filename = self._get_caller_package()
                
                should_block, reason = self._check_dynamic_import(name, package_name)
                
                if should_block:
                    self.rasp._handle_block(
                        operation=OperationType.DYNAMIC_IMPORT,
                        reason=reason,
                        message=f"Blocked dynamic import: {name}",
                        package_name=package_name,
                        module_name=module_name,
                        context={'import_name': name, 'level': level}
                    )
                
                self.rasp._record_operation(OperationType.DYNAMIC_IMPORT, package_name)
                
                return self._original_functions['__import__'](name, globals, locals, fromlist, level)
            
            builtins.__import__ = hooked___import__
            
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to install import hook: {e}")
    
    def uninstall(self) -> bool:
        try:
            import builtins
            
            if 'eval' in self._original_functions:
                builtins.eval = self._original_functions['eval']
            
            if 'exec' in self._original_functions:
                builtins.exec = self._original_functions['exec']
            
            if 'compile' in self._original_functions:
                builtins.compile = self._original_functions['compile']
            
            if '__import__' in self._original_functions:
                builtins.__import__ = self._original_functions['__import__']
            
            self._is_active = False
            return True
        except Exception as e:
            self.rasp._log_internal_error(f"Failed to uninstall code execution hook: {e}")
            return False
    
    def _check_code_execution(self, code_str: str, package_name: Optional[str]) -> Tuple[bool, Optional[BlockReason]]:
        if package_name and package_name in self.rasp.config.whitelisted_packages:
            return False, None
        
        code_lower = code_str.lower()
        
        malicious_patterns = [
            r'__import__\s*\(\s*[\'"]',
            r'getattr\s*\(\s*__builtins__',
            r'setattr\s*\(\s*__builtins__',
            r'globals\(\)\s*\[\s*[\'"]__import__',
            r'globals\(\)\s*\[\s*[\'"]eval',
            r'globals\(\)\s*\[\s*[\'"]exec',
            r'__class__\s*\.\s*__mro__',
            r'__subclasses__\s*\(\s*\)',
            r'__globals__\s*\[\s*[\'"]builtins',
            r'base64\s*\.\s*b64decode',
            r'codecs\s*\.\s*decode',
            r'binascii\s*\.\s*a2b_hex',
            r'pickle\s*\.\s*loads',
            r'pickle\s*\.\s*load',
        ]
        
        for pattern in malicious_patterns:
            if re.search(pattern, code_lower):
                return True, BlockReason.MALICIOUS_SIGNATURE
        
        suspicious_keywords = [
            '__import__',
            'globals',
            'locals',
            'vars',
            'getattr',
            'setattr',
            'delattr',
            '__builtins__',
            '__class__',
            '__mro__',
            '__subclasses__',
            '__globals__',
            '__code__',
            'func_globals',
            'im_func',
            'func_code',
        ]
        
        suspicious_count = sum(1 for kw in suspicious_keywords if kw in code_str)
        
        if suspicious_count >= 2:
            return True, BlockReason.SUSPICIOUS_BEHAVIOR
        
        return False, None
    
    def _check_dynamic_import(self, module_name: str, package_name: Optional[str]) -> Tuple[bool, Optional[BlockReason]]:
        if package_name and package_name in self.rasp.config.whitelisted_packages:
            return False, None
        
        suspicious_modules = [
            'ctypes',
            '_ctypes',
            'winreg',
            '_winreg',
            'subprocess',
            'os',
            'sys',
            'socket',
            'ssl',
            'pickle',
            'marshal',
        ]
        
        module_base = module_name.split('.')[0].lower()
        
        if module_base in suspicious_modules:
            if package_name and package_name not in self.rasp.config.whitelisted_packages:
                if package_name not in self.rasp.learned_packages:
                    pass
        
        return False, None


class RASPProtector:
    
    _instance = None
    
    def __new__(cls, config: Optional[RASPConfig] = None):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self, config: Optional[RASPConfig] = None):
        if self._initialized:
            return
        
        self.config = config or RASPConfig()
        
        self._hooks: List[BaseHook] = []
        self._is_protecting = False
        self._lock = threading.RLock()
        
        self._stats = RASPStatistics(start_time=datetime.now())
        self._alerts: List[RASPAlert] = []
        self._max_alerts = 1000
        
        self.learned_packages: Set[str] = set()
        self._learned_operations: Dict[str, Set[str]] = defaultdict(set)
        
        self._logger = self._setup_logger()
        
        self._initialized = True
    
    def _setup_logger(self) -> logging.Logger:
        logger = logging.getLogger('pyecoguard.rasp')
        logger.setLevel(getattr(logging, self.config.log_level, logging.INFO))
        
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
        if self.config.log_file:
            try:
                from logging.handlers import RotatingFileHandler
                file_handler = RotatingFileHandler(
                    self.config.log_file,
                    maxBytes=self.config.max_log_size,
                    backupCount=self.config.backup_count
                )
                file_handler.setFormatter(formatter)
                logger.addHandler(file_handler)
            except Exception as e:
                logger.warning(f"Failed to setup file logging: {e}")
        
        return logger
    
    def start_protection(self) -> bool:
        with self._lock:
            if self._is_protecting:
                self._logger.warning("RASP protection is already active")
                return True
            
            self._logger.info(f"Starting RASP protection in {self.config.mode.value} mode")
            self._logger.info(f"Alert level: {self.config.alert_level.value}")
            
            success = True
            
            if self.config.enable_file_monitoring:
                hook = FileAccessHook(self)
                if hook.install():
                    self._hooks.append(hook)
                    self._logger.info("File monitoring hook installed")
                else:
                    success = False
                    self._logger.error("Failed to install file monitoring hook")
            
            if self.config.enable_network_monitoring:
                hook = NetworkAccessHook(self)
                if hook.install():
                    self._hooks.append(hook)
                    self._logger.info("Network monitoring hook installed")
                else:
                    success = False
                    self._logger.error("Failed to install network monitoring hook")
            
            if self.config.enable_process_monitoring:
                hook = ProcessHook(self)
                if hook.install():
                    self._hooks.append(hook)
                    self._logger.info("Process monitoring hook installed")
                else:
                    success = False
                    self._logger.error("Failed to install process monitoring hook")
            
            if self.config.enable_code_execution_monitoring:
                hook = CodeExecutionHook(self)
                if hook.install():
                    self._hooks.append(hook)
                    self._logger.info("Code execution monitoring hook installed")
                else:
                    success = False
                    self._logger.error("Failed to install code execution monitoring hook")
            
            self._is_protecting = success
            
            if success:
                self._logger.info("RASP protection started successfully")
            else:
                self._logger.warning("RASP protection started with some errors")
            
            return success
    
    def stop_protection(self) -> bool:
        with self._lock:
            if not self._is_protecting:
                self._logger.warning("RASP protection is not active")
                return True
            
            self._logger.info("Stopping RASP protection")
            
            success = True
            for hook in reversed(self._hooks):
                if not hook.uninstall():
                    success = False
                    self._logger.error(f"Failed to uninstall hook: {type(hook).__name__}")
            
            self._hooks.clear()
            self._is_protecting = False
            
            self._logger.info("RASP protection stopped")
            
            return success
    
    def add_whitelist_package(self, package_name: str) -> None:
        self.config.whitelisted_packages.add(package_name)
        self._logger.info(f"Added package to whitelist: {package_name}")
    
    def remove_whitelist_package(self, package_name: str) -> bool:
        if package_name in self.config.whitelisted_packages:
            self.config.whitelisted_packages.remove(package_name)
            self._logger.info(f"Removed package from whitelist: {package_name}")
            return True
        return False
    
    def add_alert_callback(self, callback: Callable[[RASPAlert], None]) -> None:
        self.config.alert_callbacks.append(callback)
        self._logger.info("Added alert callback")
    
    def add_block_callback(self, callback: Callable[[RASPAlert], None]) -> None:
        self.config.block_callbacks.append(callback)
        self._logger.info("Added block callback")
    
    def _record_operation(self, operation_type: OperationType, package_name: Optional[str]) -> None:
        self._stats.total_operations_monitored += 1
        self._stats.operations_by_type[operation_type.value] += 1
        
        if package_name:
            self._stats.packages_monitored.add(package_name)
    
    def _handle_block(
        self,
        operation: OperationType,
        reason: BlockReason,
        message: str,
        package_name: Optional[str] = None,
        module_name: Optional[str] = None,
        file_path: Optional[str] = None,
        network_target: Optional[str] = None,
        process_command: Optional[str] = None,
        code_snippet: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None
    ) -> None:
        import uuid
        
        alert = RASPAlert(
            alert_id=str(uuid.uuid4()),
            timestamp=datetime.now().isoformat(),
            level=AlertLevel.CRITICAL,
            operation_type=operation,
            message=message,
            package_name=package_name,
            module_name=module_name,
            file_path=file_path,
            network_target=network_target,
            process_command=process_command,
            code_snippet=code_snippet,
            stack_trace=traceback.format_stack(),
            context=context or {},
            is_blocked=True,
            block_reason=reason
        )
        
        self._stats.total_blocks += 1
        self._stats.blocks_by_reason[reason.value] += 1
        
        if package_name:
            self._stats.suspicious_packages.add(package_name)
        
        self._add_alert(alert)
        
        for callback in self.config.block_callbacks:
            try:
                callback(alert)
            except Exception as e:
                self._logger.error(f"Error in block callback: {e}")
        
        for callback in self.config.alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                self._logger.error(f"Error in alert callback: {e}")
        
        self._logger.critical(f"[BLOCKED] {message} (reason: {reason.value})")
        
        if self.config.mode == RASPMode.BLOCK:
            raise RASPBlockedException(reason, message, alert)
    
    def _add_alert(self, alert: RASPAlert) -> None:
        with self._lock:
            self._alerts.append(alert)
            self._stats.total_alerts += 1
            self._stats.alerts_by_level[alert.level.value] += 1
            
            while len(self._alerts) > self._max_alerts:
                self._alerts.pop(0)
    
    def _log_internal_error(self, message: str) -> None:
        self._logger.error(message)
    
    def get_statistics(self) -> Dict[str, Any]:
        return self._stats.to_dict()
    
    def get_alerts(self, level: Optional[AlertLevel] = None, limit: int = 100) -> List[RASPAlert]:
        with self._lock:
            alerts = self._alerts
            
            if level:
                alerts = [a for a in alerts if a.level == level]
            
            return alerts[-limit:]
    
    def clear_alerts(self) -> None:
        with self._lock:
            self._alerts.clear()
            self._logger.info("Alerts cleared")
    
    def is_protecting(self) -> bool:
        return self._is_protecting
    
    def get_mode(self) -> RASPMode:
        return self.config.mode
    
    def set_mode(self, mode: RASPMode) -> None:
        self.config.mode = mode
        self._logger.info(f"RASP mode changed to: {mode.value}")


@contextmanager
def rasp_protection(config: Optional[RASPConfig] = None):
    protector = RASPProtector(config)
    protector.start_protection()
    try:
        yield protector
    finally:
        protector.stop_protection()


def get_rasp_protector() -> RASPProtector:
    return RASPProtector()


def create_rasp_config(
    mode: RASPMode = RASPMode.MONITOR,
    alert_level: AlertLevel = AlertLevel.WARNING,
    enable_file: bool = True,
    enable_network: bool = True,
    enable_process: bool = True,
    enable_code: bool = True,
    enable_import: bool = True,
    log_file: Optional[str] = None
) -> RASPConfig:
    return RASPConfig(
        mode=mode,
        alert_level=alert_level,
        enable_file_monitoring=enable_file,
        enable_network_monitoring=enable_network,
        enable_process_monitoring=enable_process,
        enable_code_execution_monitoring=enable_code,
        enable_import_monitoring=enable_import,
        log_file=log_file
    )
