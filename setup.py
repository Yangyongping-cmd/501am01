"""
PyEcoGuard - Python生态智能卫士
安装配置文件
"""

from setuptools import setup, find_packages
from pathlib import Path


VERSION = '1.0.0'
PROJECT_NAME = 'pyecoguard'
AUTHOR = 'PyEcoGuard Team'
AUTHOR_EMAIL = 'security@pyecoguard.dev'
DESCRIPTION = (
    'Python生态智能卫士 - 结合静态代码分析、深度学习NLP和实时威胁情报的安全系统'
)
LONG_DESCRIPTION = Path('README.md').read_text(encoding='utf-8') if Path('README.md').exists() else DESCRIPTION

REQUIREMENTS = [
    'python-dotenv>=1.0.0',
    'requests>=2.31.0',
    'tomlkit>=0.12.0',
]

EXTRAS_REQUIRE = {
    'nlp': [
        'transformers>=4.30.0',
        'torch>=2.0.0',
        'sentence-transformers>=2.2.0',
    ],
    'full': [
        'transformers>=4.30.0',
        'torch>=2.0.0',
        'sentence-transformers>=2.2.0',
        'bandit>=1.7.5',
        'safety>=2.3.5',
        'pandas>=2.0.0',
        'numpy>=1.24.0',
        'aiohttp>=3.8.0',
    ],
    'dev': [
        'pytest>=7.4.0',
        'pytest-cov>=4.1.0',
        'pytest-mock>=3.11.0',
        'flake8>=6.0.0',
        'black>=23.0.0',
        'isort>=5.12.0',
        'mypy>=1.4.0',
    ]
}

CLASSIFIERS = [
    'Development Status :: 4 - Beta',
    'Intended Audience :: Developers',
    'Intended Audience :: Information Technology',
    'Intended Audience :: System Administrators',
    'Topic :: Security',
    'Topic :: Software Development :: Quality Assurance',
    'Topic :: Software Development :: Testing',
    'License :: OSI Approved :: MIT License',
    'Programming Language :: Python :: 3',
    'Programming Language :: Python :: 3.8',
    'Programming Language :: Python :: 3.9',
    'Programming Language :: Python :: 3.10',
    'Programming Language :: Python :: 3.11',
    'Programming Language :: Python :: 3.12',
]

setup(
    name=PROJECT_NAME,
    version=VERSION,
    author=AUTHOR,
    author_email=AUTHOR_EMAIL,
    description=DESCRIPTION,
    long_description=LONG_DESCRIPTION,
    long_description_content_type='text/markdown',
    license='MIT',
    url='https://github.com/pyecoguard/pyecoguard',
    
    packages=find_packages(exclude=['tests', 'tests.*', 'examples', 'docs']),
    package_data={
        'pyecoguard': [
            'data/*.json',
            'data/*.yml',
            'data/*.yaml',
        ],
    },
    include_package_data=True,
    
    install_requires=REQUIREMENTS,
    extras_require=EXTRAS_REQUIRE,
    
    classifiers=CLASSIFIERS,
    python_requires='>=3.8',
    
    entry_points={
        'console_scripts': [
            'pyecoguard=main:main',
            'pyecoguard-scan=main:main',
        ],
    },
    
    keywords=[
        'security',
        'static-analysis',
        'supply-chain',
        'malware-detection',
        'typosquatting',
        'dependency-confusion',
        'nlp',
        'deep-learning',
        'pep8',
        'code-review',
        'vulnerability-scanner',
        'pypl',
        'security-audit',
    ],
    
    zip_safe=False,
)
