"""
PyEcoGuard - Python生态智能卫士
代码重构建议模块
结合PEP 8规范和安全性考虑，提供智能重构建议
"""

import ast
import re
import tokenize
import keyword
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict


class RefactorCategory(Enum):
    PEP8_STYLE = 'pep8_style'
    SECURITY = 'security'
    PERFORMANCE = 'performance'
    READABILITY = 'readability'
    MAINTAINABILITY = 'maintainability'
    BEST_PRACTICE = 'best_practice'


class RefactorSeverity(Enum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'
    INFO = 'info'


@dataclass
class RefactorSuggestion:
    category: RefactorCategory
    severity: RefactorSeverity
    rule_id: str
    title: str
    description: str
    file_path: str
    line_number: int
    column: int = 0
    original_code: str = ''
    suggested_code: str = ''
    explanation: str = ''
    can_auto_fix: bool = False
    references: List[str] = field(default_factory=list)
    context_lines: Dict[int, str] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'category': self.category.value,
            'severity': self.severity.value,
            'rule_id': self.rule_id,
            'title': self.title,
            'description': self.description,
            'file_path': self.file_path,
            'line_number': self.line_number,
            'column': self.column,
            'original_code': self.original_code,
            'suggested_code': self.suggested_code,
            'explanation': self.explanation,
            'can_auto_fix': self.can_auto_fix,
            'references': self.references,
            'context_lines': self.context_lines
        }


@dataclass
class RefactorResult:
    file_path: str
    suggestions: List[RefactorSuggestion] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)
    scan_time_ms: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'file_path': self.file_path,
            'suggestions': [s.to_dict() for s in self.suggestions],
            'statistics': self.statistics,
            'scan_time_ms': self.scan_time_ms
        }


class SecurityRefactorRules:
    
    RULES = [
        {
            'id': 'SEC001',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.CRITICAL,
            'title': '使用eval()函数',
            'description': '发现使用危险的eval()函数，可能导致任意代码执行',
            'explanation': 'eval()函数执行包含任意Python代码的字符串。如果字符串来自不可信源，'
                          '攻击者可以执行任意代码，这是严重的安全漏洞。',
            'suggestion': '使用ast.literal_eval()替代eval()来安全地解析Python字面量，'
                         '或者使用专门的解析器处理用户输入。',
            'pattern': r'eval\s*\(',
            'replacement': 'ast.literal_eval(',
            'auto_fix': True,
            'references': ['CWE-94', 'https://docs.python.org/3/library/ast.html#ast.literal_eval']
        },
        {
            'id': 'SEC002',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.CRITICAL,
            'title': '使用exec()函数',
            'description': '发现使用危险的exec()函数，可能导致任意代码执行',
            'explanation': 'exec()函数执行包含任意Python代码的字符串。这是极其危险的，'
                          '因为它允许执行任意代码。',
            'suggestion': '重构代码以避免使用exec()。使用更安全的替代方案，如配置驱动的代码。',
            'pattern': r'exec\s*\(',
            'auto_fix': False,
            'references': ['CWE-94']
        },
        {
            'id': 'SEC003',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': '使用pickle反序列化',
            'description': '发现使用pickle反序列化不可信数据',
            'explanation': 'pickle反序列化来自不可信源的数据可能导致任意代码执行。'
                          '攻击者可以构造恶意的pickle对象来执行任意命令。',
            'suggestion': '使用更安全的序列化格式如JSON。如果必须使用pickle，'
                         '只反序列化来自可信源的数据，并考虑加密和签名验证。',
            'pattern': r'pickle\.(?:load|loads)\s*\(',
            'auto_fix': False,
            'references': ['CWE-502', 'PYSEC-2019-2']
        },
        {
            'id': 'SEC004',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': '使用yaml.load()',
            'description': '发现使用不安全的yaml.load()',
            'explanation': 'yaml.load()在默认配置下可以执行任意Python代码，'
                          '这是一个已知的安全问题。',
            'suggestion': '使用yaml.safe_load()替代yaml.load()。',
            'pattern': r'yaml\.load\s*\(',
            'replacement': 'yaml.safe_load(',
            'auto_fix': True,
            'references': ['CWE-502', 'PYSEC-2017-43']
        },
        {
            'id': 'SEC005',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': 'subprocess使用shell=True',
            'description': '发现subprocess调用使用shell=True，存在命令注入风险',
            'explanation': '当shell=True时，subprocess会将参数传递给shell解释器，'
                          '如果参数包含用户输入，攻击者可以注入额外的shell命令。',
            'suggestion': '使用shell=False（默认值），并将命令作为列表传递。'
                         '如果必须使用shell，确保所有输入都经过严格验证和转义。',
            'pattern': r'subprocess\.(?:Popen|call|run|check_output|check_call)\s*\([^)]*shell\s*=\s*True',
            'auto_fix': False,
            'references': ['CWE-78']
        },
        {
            'id': 'SEC006',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': '硬编码密码/密钥',
            'description': '发现硬编码的敏感数据',
            'explanation': '在代码中硬编码密码、API密钥或其他敏感数据是一种不良的安全实践。'
                          '这些数据可以被任何访问代码库的人看到。',
            'suggestion': '使用环境变量、密钥管理服务(KMS)或加密的配置文件来存储敏感数据。',
            'pattern': r'(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|auth[_-]?key)\s*[=:]\s*[\'"][^\'"]{4,}[\'"]',
            'auto_fix': False,
            'references': ['CWE-798']
        },
        {
            'id': 'SEC007',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用不安全的随机数生成器',
            'description': '发现使用random模块生成安全敏感数据',
            'explanation': 'random模块使用伪随机数生成器，不适合生成密码、tokens或其他安全敏感数据。',
            'suggestion': '对于安全敏感场景，使用secrets模块替代random。',
            'pattern': r'random\.(?:random|randint|randrange|choice|choices|sample)\s*\(',
            'auto_fix': False,
            'references': ['CWE-330', 'https://docs.python.org/3/library/secrets.html']
        },
        {
            'id': 'SEC008',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': '使用弱密码算法MD5',
            'description': '发现使用MD5哈希算法',
            'explanation': 'MD5已被证明存在碰撞攻击，不适合用于密码存储或数据完整性验证。',
            'suggestion': '使用SHA-256或更强的哈希算法。对于密码存储，使用bcrypt、scrypt或argon2。',
            'pattern': r'hashlib\.md5\s*\(',
            'auto_fix': False,
            'references': ['CWE-327']
        },
        {
            'id': 'SEC009',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用弱密码算法SHA1',
            'description': '发现使用SHA1哈希算法',
            'explanation': 'SHA1已被证明存在碰撞攻击，不适合用于密码存储或数据完整性验证。',
            'suggestion': '使用SHA-256或更强的哈希算法。',
            'pattern': r'hashlib\.sha1\s*\(',
            'auto_fix': False,
            'references': ['CWE-327']
        },
        {
            'id': 'SEC010',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': '使用不安全的临时文件创建',
            'description': '发现使用tempfile.mktemp()',
            'explanation': 'mktemp()在文件创建和使用之间存在竞态条件漏洞，'
                          '攻击者可能替换或访问临时文件。',
            'suggestion': '使用tempfile.NamedTemporaryFile()或mkstemp()替代。',
            'pattern': r'tempfile\.mktemp\s*\(',
            'replacement': 'tempfile.NamedTemporaryFile(',
            'auto_fix': True,
            'references': ['CWE-377', 'CWE-367']
        },
        {
            'id': 'SEC011',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.MEDIUM,
            'title': 'SQL字符串拼接',
            'description': '发现使用字符串拼接构造SQL查询',
            'explanation': '使用字符串拼接构造SQL查询会导致SQL注入漏洞，'
                          '攻击者可以通过恶意输入执行任意SQL命令。',
            'suggestion': '使用参数化查询(prepared statements)或ORM替代字符串拼接。',
            'pattern': r'\.execute\s*\(\s*[fF]?[\'"]',
            'auto_fix': False,
            'references': ['CWE-89']
        },
        {
            'id': 'SEC012',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.HIGH,
            'title': '使用__import__动态导入',
            'description': '发现使用__import__进行动态导入',
            'explanation': '__import__允许动态导入模块，如果模块名来自用户输入，'
                          '可能导致任意代码执行。',
            'suggestion': '使用importlib.import_module()替代，并验证模块名是否在白名单中。',
            'pattern': r'__import__\s*\(',
            'auto_fix': False,
            'references': ['CWE-706']
        },
        {
            'id': 'SEC013',
            'category': RefactorCategory.SECURITY,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用assert进行生产环境验证',
            'description': '发现使用assert语句进行关键验证',
            'explanation': '当Python以优化模式(-O)运行时，assert语句会被完全移除。'
                          '使用assert进行关键验证可能导致安全漏洞。',
            'suggestion': '使用显式的条件检查和异常抛出替代assert进行关键验证。',
            'pattern': r'^assert\s+',
            'auto_fix': False,
            'references': ['CWE-703']
        }
    ]


class PEP8RefactorRules:
    
    RULES = [
        {
            'id': 'E501',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.LOW,
            'title': '行长度超过限制',
            'description': '发现超过最大行长度限制的代码行',
            'explanation': 'PEP 8建议行长度不超过79个字符，长行会降低代码可读性。',
            'suggestion': '将长行拆分为多行，使用括号或续行符。',
            'auto_fix': False,
            'references': ['PEP 8: Maximum Line Length']
        },
        {
            'id': 'E111',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.LOW,
            'title': '缩进不是4的倍数',
            'description': '发现缩进不正确的代码',
            'explanation': 'PEP 8建议使用4个空格进行缩进。',
            'suggestion': '确保使用4个空格进行缩进，不要混用制表符和空格。',
            'auto_fix': True,
            'references': ['PEP 8: Indentation']
        },
        {
            'id': 'E203',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '冒号前有空格',
            'description': '发现冒号前有不必要的空格',
            'explanation': 'PEP 8建议冒号前不应有空格，冒号后应有空格(除非在切片中)。',
            'suggestion': '移除冒号前的空格。',
            'pattern': r'(\S)\s*:\s*(\S)',
            'replacement': r'\1: \2',
            'auto_fix': True,
            'references': ['PEP 8: Whitespace in Expressions and Statements']
        },
        {
            'id': 'E225',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.LOW,
            'title': '运算符周围缺少空格',
            'description': '发现运算符周围缺少空格',
            'explanation': 'PEP 8建议在赋值运算符和比较运算符周围添加空格。',
            'suggestion': '在运算符周围添加适当的空格。',
            'auto_fix': True,
            'references': ['PEP 8: Pet Peeves']
        },
        {
            'id': 'E261',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '注释前缺少空格',
            'description': '发现行内注释前缺少空格',
            'explanation': 'PEP 8建议在行内注释前至少有两个空格，注释符号后有一个空格。',
            'suggestion': '在#前添加两个空格，在#后添加一个空格。',
            'auto_fix': True,
            'references': ['PEP 8: Inline Comments']
        },
        {
            'id': 'E302',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.LOW,
            'title': '函数和类定义间缺少空行',
            'description': '发现函数和类定义间缺少空行',
            'explanation': 'PEP 8建议在顶级函数和类定义间使用两个空行。',
            'suggestion': '确保函数和类定义间有适当的空行。',
            'auto_fix': True,
            'references': ['PEP 8: Blank Lines']
        },
        {
            'id': 'E305',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '函数/类定义后空行过多',
            'description': '发现函数/类定义后空行过多',
            'explanation': 'PEP 8建议函数/类定义间使用两个空行，方法定义间使用一个空行。',
            'suggestion': '限制空行数量。',
            'auto_fix': True,
            'references': ['PEP 8: Blank Lines']
        },
        {
            'id': 'E502',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.LOW,
            'title': '反斜杠续行',
            'description': '发现使用反斜杠进行续行',
            'explanation': 'PEP 8建议优先使用括号进行隐式续行，而不是反斜杠。',
            'suggestion': '使用括号替代反斜杠进行续行。',
            'auto_fix': False,
            'references': ['PEP 8: Maximum Line Length']
        },
        {
            'id': 'W191',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用制表符缩进',
            'description': '发现使用制表符进行缩进',
            'explanation': 'PEP 8建议只使用空格进行缩进，不要使用制表符。',
            'suggestion': '将制表符替换为4个空格。',
            'auto_fix': True,
            'references': ['PEP 8: Indentation']
        },
        {
            'id': 'W291',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '行尾有尾随空格',
            'description': '发现行尾有尾随空格',
            'explanation': 'PEP 8建议避免行尾尾随空格。',
            'suggestion': '移除行尾的尾随空格。',
            'pattern': r'\s+$',
            'replacement': '',
            'auto_fix': True,
            'references': ['PEP 8: Pet Peeves']
        },
        {
            'id': 'W292',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '文件末尾缺少空行',
            'description': '发现文件末尾缺少空行',
            'explanation': 'PEP 8建议文件以单个空行结束。',
            'suggestion': '在文件末尾添加一个空行。',
            'auto_fix': True,
            'references': ['PEP 8: Blank Lines']
        },
        {
            'id': 'W293',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '空白行包含空格',
            'description': '发现空白行包含空格',
            'explanation': '空白行不应包含任何空格。',
            'suggestion': '移除空白行中的空格。',
            'auto_fix': True,
            'references': ['PEP 8: Pet Peeves']
        },
        {
            'id': 'W391',
            'category': RefactorCategory.PEP8_STYLE,
            'severity': RefactorSeverity.INFO,
            'title': '文件末尾空行过多',
            'description': '发现文件末尾空行过多',
            'explanation': 'PEP 8建议文件以单个空行结束。',
            'suggestion': '移除多余的空行。',
            'auto_fix': True,
            'references': ['PEP 8: Blank Lines']
        }
    ]


class BestPracticeRules:
    
    RULES = [
        {
            'id': 'BP001',
            'category': RefactorCategory.BEST_PRACTICE,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用open()但未使用with语句',
            'description': '发现使用open()但未使用上下文管理器',
            'explanation': '不使用with语句打开文件可能导致资源泄漏，'
                          '如果异常发生时文件未正确关闭。',
            'suggestion': '使用with语句打开文件，确保正确关闭。',
            'auto_fix': False,
            'references': ['PEP 343: The "with" statement']
        },
        {
            'id': 'BP002',
            'category': RefactorCategory.BEST_PRACTICE,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用不推荐的异常处理',
            'description': '发现使用空的except:子句',
            'explanation': '空的except:子句会捕获所有异常，包括系统退出和键盘中断，'
                          '这可能隐藏真正的问题。',
            'suggestion': '捕获特定的异常类型，如except Exception:或更具体的异常。',
            'pattern': r'except\s*:',
            'replacement': 'except Exception:',
            'auto_fix': True,
            'references': ['PEP 8: Programming Recommendations']
        },
        {
            'id': 'BP003',
            'category': RefactorCategory.BEST_PRACTICE,
            'severity': RefactorSeverity.LOW,
            'title': '使用type()进行类型检查',
            'description': '发现使用type()进行类型比较',
            'explanation': '使用type()进行类型检查不会考虑继承关系，'
                          'isinstance()是更好的选择。',
            'suggestion': '使用isinstance()替代type()进行类型检查。',
            'auto_fix': False,
            'references': ['PEP 8: Programming Recommendations']
        },
        {
            'id': 'BP004',
            'category': RefactorCategory.PERFORMANCE,
            'severity': RefactorSeverity.LOW,
            'title': '在循环中使用+拼接字符串',
            'description': '发现使用+在循环中拼接字符串',
            'explanation': '字符串是不可变的，使用+在循环中拼接字符串会创建大量临时对象，'
                          '导致性能问题。',
            'suggestion': '使用列表收集字符串，然后使用str.join()一次性拼接。',
            'auto_fix': False,
            'references': ['Python Performance Tips']
        },
        {
            'id': 'BP005',
            'category': RefactorCategory.READABILITY,
            'severity': RefactorSeverity.LOW,
            'title': '使用单字母变量名',
            'description': '发现使用单字母变量名(除了常规的i, j, k等)',
            'explanation': '单字母变量名降低代码可读性，使用描述性变量名可以提高代码可维护性。',
            'suggestion': '使用有意义的变量名。',
            'auto_fix': False,
            'references': ['PEP 8: Naming Conventions']
        },
        {
            'id': 'BP006',
            'category': RefactorCategory.BEST_PRACTICE,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用全局变量',
            'description': '发现使用global关键字',
            'explanation': '全局变量使代码难以测试和维护，因为它们在函数间创建隐式依赖。',
            'suggestion': '使用函数参数和返回值替代全局变量，或使用类封装状态。',
            'pattern': r'^global\s+',
            'auto_fix': False,
            'references': ['PEP 8: Programming Recommendations']
        },
        {
            'id': 'BP007',
            'category': RefactorCategory.MAINTAINABILITY,
            'severity': RefactorSeverity.LOW,
            'title': '函数过长',
            'description': '发现函数超过50行',
            'explanation': '过长的函数难以理解、测试和维护。',
            'suggestion': '将长函数拆分为多个小的、职责单一的函数。',
            'auto_fix': False,
            'references': ['Clean Code: Functions']
        },
        {
            'id': 'BP008',
            'category': RefactorCategory.MAINTAINABILITY,
            'severity': RefactorSeverity.LOW,
            'title': '函数参数过多',
            'description': '发现函数有超过5个参数',
            'explanation': '参数过多的函数难以使用和理解，可能是职责过多的迹象。',
            'suggestion': '考虑使用数据类或命名元组将相关参数分组。',
            'auto_fix': False,
            'references': ['Clean Code: Functions']
        },
        {
            'id': 'BP009',
            'category': RefactorCategory.BEST_PRACTICE,
            'severity': RefactorSeverity.MEDIUM,
            'title': '使用裸raise语句',
            'description': '发现except块中使用裸raise之外的地方使用raise',
            'explanation': '不适当的异常重新抛出可能丢失原始异常信息。',
            'suggestion': '在re-raise时使用raise ... from，或正确地捕获和处理异常。',
            'auto_fix': False,
            'references': ['PEP 8: Programming Recommendations']
        },
        {
            'id': 'BP010',
            'category': RefactorCategory.BEST_PRACTICE,
            'severity': RefactorSeverity.LOW,
            'title': '使用__del__方法',
            'description': '发现定义了__del__方法',
            'explanation': '__del__方法的执行时机是不确定的，可能导致资源管理问题。',
            'suggestion': '使用上下文管理器(__enter__/__exit__)替代__del__进行资源管理。',
            'auto_fix': False,
            'references': ['Python Data Model: __del__']
        }
    ]


class CodeRefactorAnalyzer:
    
    def __init__(self, config=None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        self.refactor_config = config.refactor
        
        self._all_rules = (
            SecurityRefactorRules.RULES +
            PEP8RefactorRules.RULES +
            BestPracticeRules.RULES
        )
        
        self._security_rules = {r['id']: r for r in SecurityRefactorRules.RULES}
        self._pep8_rules = {r['id']: r for r in PEP8RefactorRules.RULES}
        self._best_practice_rules = {r['id']: r for r in BestPracticeRules.RULES}
    
    def analyze_file(self, file_path: str) -> RefactorResult:
        import time
        start_time = time.time()
        
        file_path = Path(file_path)
        
        if not file_path.exists():
            return RefactorResult(
                file_path=str(file_path),
                statistics={'error': 'File not found'}
            )
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
                lines = source_code.split('\n')
        except Exception as e:
            return RefactorResult(
                file_path=str(file_path),
                statistics={'error': str(e)}
            )
        
        suggestions: List[RefactorSuggestion] = []
        
        if self.refactor_config.security_optimizations:
            security_suggestions = self._analyze_security(lines, str(file_path), source_code)
            suggestions.extend(security_suggestions)
        
        if self.refactor_config.pep8_enabled:
            pep8_suggestions = self._analyze_pep8(lines, str(file_path), source_code)
            suggestions.extend(pep8_suggestions)
        
        best_practice_suggestions = self._analyze_best_practices(lines, str(file_path), source_code)
        suggestions.extend(best_practice_suggestions)
        
        try:
            ast_suggestions = self._analyze_ast(source_code, str(file_path), lines)
            suggestions.extend(ast_suggestions)
        except Exception:
            pass
        
        statistics = self._generate_statistics(suggestions)
        
        return RefactorResult(
            file_path=str(file_path),
            suggestions=suggestions,
            statistics=statistics,
            scan_time_ms=(time.time() - start_time) * 1000
        )
    
    def _analyze_security(self, lines: List[str], file_path: str, source_code: str) -> List[RefactorSuggestion]:
        suggestions: List[RefactorSuggestion] = []
        
        for rule in SecurityRefactorRules.RULES:
            if rule['id'] in self.refactor_config.ignore_rules:
                continue
            
            severity_thresholds = {
                'info': RefactorSeverity.INFO,
                'low': RefactorSeverity.LOW,
                'medium': RefactorSeverity.MEDIUM,
                'high': RefactorSeverity.HIGH,
                'critical': RefactorSeverity.CRITICAL
            }
            
            min_severity = severity_thresholds.get(
                self.refactor_config.suggestion_level,
                RefactorSeverity.MEDIUM
            )
            
            severity_order = [
                RefactorSeverity.INFO,
                RefactorSeverity.LOW,
                RefactorSeverity.MEDIUM,
                RefactorSeverity.HIGH,
                RefactorSeverity.CRITICAL
            ]
            
            if severity_order.index(rule['severity']) < severity_order.index(min_severity):
                continue
            
            pattern = rule.get('pattern')
            if pattern:
                if 'replacement' in rule or r'shell\s*=\s*True' in pattern:
                    for line_num, line in enumerate(lines, 1):
                        match = re.search(pattern, line)
                        if match:
                            context = self._get_context(lines, line_num)
                            
                            suggested = line
                            if rule.get('auto_fix') and 'replacement' in rule:
                                suggested = re.sub(
                                    rule.get('pattern', ''),
                                    rule.get('replacement', ''),
                                    line
                                )
                            
                            suggestion = RefactorSuggestion(
                                category=rule['category'],
                                severity=rule['severity'],
                                rule_id=rule['id'],
                                title=rule['title'],
                                description=rule['description'],
                                file_path=file_path,
                                line_number=line_num,
                                column=match.start() + 1,
                                original_code=line.strip(),
                                suggested_code=suggested.strip() if suggested != line else '',
                                explanation=rule['explanation'] + ' ' + rule['suggestion'],
                                can_auto_fix=rule.get('auto_fix', False),
                                references=rule.get('references', []),
                                context_lines=context
                            )
                            suggestions.append(suggestion)
        
        return suggestions
    
    def _analyze_pep8(self, lines: List[str], file_path: str, source_code: str) -> List[RefactorSuggestion]:
        suggestions: List[RefactorSuggestion] = []
        
        max_line_length = self.refactor_config.max_line_length
        
        for line_num, line in enumerate(lines, 1):
            if len(line) > max_line_length:
                if not line.strip().startswith('#'):
                    context = self._get_context(lines, line_num)
                    suggestion = RefactorSuggestion(
                        category=RefactorCategory.PEP8_STYLE,
                        severity=RefactorSeverity.LOW,
                        rule_id='E501',
                        title='行长度超过限制',
                        description=f'行长度为 {len(line)}，超过限制 {max_line_length}',
                        file_path=file_path,
                        line_number=line_num,
                        column=max_line_length + 1,
                        original_code=line.strip(),
                        explanation='PEP 8建议行长度不超过79个字符。考虑将长行拆分为多行。',
                        can_auto_fix=False,
                        references=['PEP 8: Maximum Line Length'],
                        context_lines=context
                    )
                    suggestions.append(suggestion)
            
            if '\t' in line:
                tab_pos = line.index('\t')
                context = self._get_context(lines, line_num)
                suggestion = RefactorSuggestion(
                    category=RefactorCategory.PEP8_STYLE,
                    severity=RefactorSeverity.MEDIUM,
                    rule_id='W191',
                    title='使用制表符缩进',
                    description='发现使用制表符进行缩进',
                    file_path=file_path,
                    line_number=line_num,
                    column=tab_pos + 1,
                    original_code=line.strip(),
                    explanation='PEP 8建议只使用空格进行缩进。将制表符替换为4个空格。',
                    can_auto_fix=True,
                    references=['PEP 8: Indentation'],
                    context_lines=context
                )
                suggestions.append(suggestion)
            
            stripped = line.rstrip()
            if stripped != line:
                context = self._get_context(lines, line_num)
                suggestion = RefactorSuggestion(
                    category=RefactorCategory.PEP8_STYLE,
                    severity=RefactorSeverity.INFO,
                    rule_id='W291',
                    title='行尾有尾随空格',
                    description='发现行尾有尾随空格',
                    file_path=file_path,
                    line_number=line_num,
                    column=len(stripped) + 1,
                    original_code=line,
                    suggested_code=stripped,
                    explanation='PEP 8建议避免行尾尾随空格。',
                    can_auto_fix=True,
                    references=['PEP 8: Pet Peeves'],
                    context_lines=context
                )
                suggestions.append(suggestion)
            
            if not line.strip() and line.strip() != line:
                context = self._get_context(lines, line_num)
                suggestion = RefactorSuggestion(
                    category=RefactorCategory.PEP8_STYLE,
                    severity=RefactorSeverity.INFO,
                    rule_id='W293',
                    title='空白行包含空格',
                    description='发现空白行包含空格',
                    file_path=file_path,
                    line_number=line_num,
                    original_code=repr(line),
                    suggested_code='',
                    explanation='空白行不应包含任何空格。',
                    can_auto_fix=True,
                    references=['PEP 8: Pet Peeves'],
                    context_lines=context
                )
                suggestions.append(suggestion)
        
        return suggestions
    
    def _analyze_best_practices(self, lines: List[str], file_path: str, source_code: str) -> List[RefactorSuggestion]:
        suggestions: List[RefactorSuggestion] = []
        
        for line_num, line in enumerate(lines, 1):
            if re.match(r'\s*global\s+\w+', line):
                context = self._get_context(lines, line_num)
                suggestion = RefactorSuggestion(
                    category=RefactorCategory.BEST_PRACTICE,
                    severity=RefactorSeverity.MEDIUM,
                    rule_id='BP006',
                    title='使用global关键字',
                    description='发现使用global关键字声明全局变量',
                    file_path=file_path,
                    line_number=line_num,
                    original_code=line.strip(),
                    explanation='全局变量使代码难以测试和维护。考虑使用函数参数或类封装状态。',
                    can_auto_fix=False,
                    references=['PEP 8: Programming Recommendations'],
                    context_lines=context
                )
                suggestions.append(suggestion)
            
            if re.match(r'\s*except\s*:', line):
                context = self._get_context(lines, line_num)
                suggestion = RefactorSuggestion(
                    category=RefactorCategory.BEST_PRACTICE,
                    severity=RefactorSeverity.MEDIUM,
                    rule_id='BP002',
                    title='使用空的except:子句',
                    description='发现使用空的except:子句',
                    file_path=file_path,
                    line_number=line_num,
                    original_code=line.strip(),
                    suggested_code=line.strip().replace('except:', 'except Exception:'),
                    explanation='空的except:子句会捕获所有异常，包括系统退出。建议捕获特定的异常类型。',
                    can_auto_fix=True,
                    references=['PEP 8: Programming Recommendations'],
                    context_lines=context
                )
                suggestions.append(suggestion)
        
        return suggestions
    
    def _analyze_ast(self, source_code: str, file_path: str, lines: List[str]) -> List[RefactorSuggestion]:
        suggestions: List[RefactorSuggestion] = []
        
        tree = ast.parse(source_code)
        
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                func_lines = self._get_node_lines(node, lines)
                
                if len(func_lines) > 50:
                    context = self._get_context(lines, node.lineno)
                    suggestion = RefactorSuggestion(
                        category=RefactorCategory.MAINTAINABILITY,
                        severity=RefactorSeverity.LOW,
                        rule_id='BP007',
                        title='函数过长',
                        description=f'函数 "{node.name}" 有 {len(func_lines)} 行',
                        file_path=file_path,
                        line_number=node.lineno,
                        original_code=f'def {node.name}(...): ...',
                        explanation='过长的函数难以理解和维护。考虑将其拆分为多个小函数。',
                        can_auto_fix=False,
                        references=['Clean Code: Functions'],
                        context_lines=context
                    )
                    suggestions.append(suggestion)
                
                num_params = len(node.args.args)
                if num_params > 5:
                    context = self._get_context(lines, node.lineno)
                    suggestion = RefactorSuggestion(
                        category=RefactorCategory.MAINTAINABILITY,
                        severity=RefactorSeverity.LOW,
                        rule_id='BP008',
                        title='函数参数过多',
                        description=f'函数 "{node.name}" 有 {num_params} 个参数',
                        file_path=file_path,
                        line_number=node.lineno,
                        original_code=f'def {node.name}(...):',
                        explanation='参数过多的函数难以使用。考虑使用数据类将参数分组。',
                        can_auto_fix=False,
                        references=['Clean Code: Functions'],
                        context_lines=context
                    )
                    suggestions.append(suggestion)
            
            elif isinstance(node, ast.If) and hasattr(node.test, 'comparators'):
                for comparator in node.test.comparators:
                    if isinstance(comparator, ast.Name) and comparator.id == 'type':
                        context = self._get_context(lines, node.lineno)
                        suggestion = RefactorSuggestion(
                            category=RefactorCategory.BEST_PRACTICE,
                            severity=RefactorSeverity.LOW,
                            rule_id='BP003',
                            title='使用type()进行类型比较',
                            description='发现使用type()进行类型比较',
                            file_path=file_path,
                            line_number=node.lineno,
                            explanation='使用isinstance()替代type()进行类型检查，因为它考虑继承关系。',
                            can_auto_fix=False,
                            references=['PEP 8: Programming Recommendations'],
                            context_lines=context
                        )
                        suggestions.append(suggestion)
            
            elif isinstance(node, ast.Call):
                func_name = self._get_func_name(node.func)
                
                if 'open' in func_name and not self._is_in_with_statement(node, tree):
                    context = self._get_context(lines, node.lineno)
                    suggestion = RefactorSuggestion(
                        category=RefactorCategory.BEST_PRACTICE,
                        severity=RefactorSeverity.MEDIUM,
                        rule_id='BP001',
                        title='使用open()但未使用with语句',
                        description='发现使用open()但未使用上下文管理器',
                        file_path=file_path,
                        line_number=node.lineno,
                        explanation='使用with语句打开文件，确保在任何情况下都能正确关闭文件。',
                        can_auto_fix=False,
                        references=['PEP 343: The "with" statement'],
                        context_lines=context
                    )
                    suggestions.append(suggestion)
        
        return suggestions
    
    def _get_func_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return f"{self._get_func_name(node.value)}.{node.attr}"
        elif isinstance(node, ast.Call):
            return self._get_func_name(node.func)
        return str(node)
    
    def _is_in_with_statement(self, node: ast.AST, tree: ast.Module) -> bool:
        for parent_node in ast.walk(tree):
            if isinstance(parent_node, ast.With):
                for item in parent_node.items:
                    if isinstance(item.context_expr, ast.Call):
                        if self._get_func_name(item.context_expr.func) == 'open':
                            return True
        return False
    
    def _get_node_lines(self, node: ast.AST, lines: List[str]) -> List[str]:
        start_line = getattr(node, 'lineno', 1)
        end_line = getattr(node, 'end_lineno', start_line)
        return lines[start_line - 1:end_line]
    
    def _get_context(self, lines: List[str], line_num: int, context_lines: int = 2) -> Dict[int, str]:
        context = {}
        start = max(0, line_num - context_lines - 1)
        end = min(len(lines), line_num + context_lines)
        
        for i in range(start, end):
            context[i + 1] = lines[i]
        
        return context
    
    def _generate_statistics(self, suggestions: List[RefactorSuggestion]) -> Dict[str, Any]:
        stats = {
            'total_suggestions': len(suggestions),
            'by_category': defaultdict(int),
            'by_severity': defaultdict(int),
            'auto_fixable': 0
        }
        
        for suggestion in suggestions:
            stats['by_category'][suggestion.category.value] += 1
            stats['by_severity'][suggestion.severity.value] += 1
            if suggestion.can_auto_fix:
                stats['auto_fixable'] += 1
        
        stats['by_category'] = dict(stats['by_category'])
        stats['by_severity'] = dict(stats['by_severity'])
        
        return stats
    
    def analyze_directory(self, directory_path: str) -> List[RefactorResult]:
        directory_path = Path(directory_path)
        results = []
        
        if not directory_path.is_dir():
            return [self.analyze_file(str(directory_path))]
        
        excluded_dirs = self.config.security.excluded_dirs
        
        for root, dirs, files in os.walk(str(directory_path)):
            dirs_to_remove = []
            for d in dirs:
                if d in excluded_dirs:
                    dirs_to_remove.append(d)
            for d in dirs_to_remove:
                dirs.remove(d)
            
            for file in files:
                if file.endswith('.py'):
                    file_path = Path(root) / file
                    result = self.analyze_file(str(file_path))
                    results.append(result)
        
        return results
    
    def apply_auto_fixes(self, file_path: str, suggestions: List[RefactorSuggestion]) -> Tuple[str, int]:
        file_path = Path(file_path)
        
        if not file_path.exists():
            return '', 0
        
        with open(file_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
        
        fixes_applied = 0
        
        for suggestion in sorted(suggestions, key=lambda s: s.line_number, reverse=True):
            if not suggestion.can_auto_fix:
                continue
            
            line_idx = suggestion.line_number - 1
            if 0 <= line_idx < len(lines):
                original_line = lines[line_idx]
                
                if suggestion.rule_id in ['W291', 'W293']:
                    lines[line_idx] = original_line.rstrip() + '\n'
                    fixes_applied += 1
                elif suggestion.rule_id == 'W191':
                    lines[line_idx] = original_line.replace('\t', '    ')
                    fixes_applied += 1
                elif suggestion.rule_id == 'BP002':
                    lines[line_idx] = original_line.replace('except:', 'except Exception:')
                    fixes_applied += 1
        
        new_content = ''.join(lines)
        
        return new_content, fixes_applied


def create_refactor_analyzer(config=None) -> CodeRefactorAnalyzer:
    return CodeRefactorAnalyzer(config)
