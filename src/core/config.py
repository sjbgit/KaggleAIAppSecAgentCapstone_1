"""
Core configuration module for the Threat Modeling Agent system.

This module provides centralized configuration management for the multi-agent
threat modeling system, including API keys, agent settings, and security parameters.
"""

import os
from pathlib import Path
from typing import Dict, List, Optional
from pydantic import BaseModel, Field, validator
from enum import Enum


class ThreatModelingFramework(str, Enum):
    """Supported threat modeling frameworks."""
    STRIDE = "stride"
    PASTA = "pasta"
    TRIKE = "trike"
    VAST = "vast"
    OCTAVE = "octave"


class SecurityFramework(str, Enum):
    """Security compliance frameworks for mapping."""
    NIST_CSF = "nist_csf"
    ISO_27001 = "iso_27001"
    OWASP_TOP_10 = "owasp_top_10"
    OWASP_LLM_TOP_10 = "owasp_llm_top_10"
    CIS_CONTROLS = "cis_controls"
    SOC2 = "soc2"


class AgentConfig(BaseModel):
    """Configuration for individual agents."""
    name: str
    model: str = "gemini-1.5-pro"
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=8192, gt=0)
    timeout: int = Field(default=30, gt=0)
    retry_count: int = Field(default=3, ge=0)


class SystemConfig(BaseModel):
    """Main system configuration."""

    # API Configuration
    gemini_api_key: Optional[str] = None
    openai_api_key: Optional[str] = None

    # Agent Configuration
    primary_framework: ThreatModelingFramework = ThreatModelingFramework.STRIDE
    enabled_frameworks: List[SecurityFramework] = [
        SecurityFramework.NIST_CSF,
        SecurityFramework.OWASP_TOP_10,
        SecurityFramework.OWASP_LLM_TOP_10
    ]

    # Agent Pool Configuration
    threat_analysis_agent: AgentConfig = Field(
        default_factory=lambda: AgentConfig(
            name="threat_analysis_agent",
            temperature=0.1
        )
    )

    risk_assessment_agent: AgentConfig = Field(
        default_factory=lambda: AgentConfig(
            name="risk_assessment_agent",
            temperature=0.2
        )
    )

    compliance_agent: AgentConfig = Field(
        default_factory=lambda: AgentConfig(
            name="compliance_agent",
            temperature=0.1
        )
    )

    intelligence_agent: AgentConfig = Field(
        default_factory=lambda: AgentConfig(
            name="intelligence_agent",
            temperature=0.3
        )
    )

    reporting_agent: AgentConfig = Field(
        default_factory=lambda: AgentConfig(
            name="reporting_agent",
            temperature=0.2
        )
    )

    # System Settings
    max_concurrent_agents: int = Field(default=5, gt=0)
    session_timeout: int = Field(default=3600, gt=0)
    enable_logging: bool = True
    log_level: str = "INFO"

    # Database Configuration
    database_url: str = "sqlite:///./threat_models.db"

    # External API Settings
    cve_api_url: str = "https://cve.circl.lu/api"
    mitre_api_url: str = "https://attack.mitre.org/api"
    nist_nvd_url: str = "https://services.nvd.nist.gov/rest/json"

    @validator('gemini_api_key', pre=True, always=True)
    def load_gemini_api_key(cls, v):
        """Load Gemini API key from environment or config file."""
        if v:
            return v

        # Try environment variable first
        env_key = os.getenv('GEMINI_API_KEY')
        if env_key:
            return env_key

        # Try config file
        config_path = Path('config/api_key.txt')
        if config_path.exists():
            return config_path.read_text().strip()

        return None

    class Config:
        """Pydantic configuration."""
        env_prefix = "THREAT_AGENT_"
        case_sensitive = False


# Global configuration instance
_config: Optional[SystemConfig] = None


def get_config() -> SystemConfig:
    """Get the global configuration instance."""
    global _config
    if _config is None:
        _config = SystemConfig()
    return _config


def reload_config() -> SystemConfig:
    """Reload the configuration from environment and files."""
    global _config
    _config = SystemConfig()
    return _config


# STRIDE Framework Configuration
STRIDE_CATEGORIES = {
    "Spoofing": {
        "description": "Impersonating something or someone else",
        "examples": ["Identity theft", "Authentication bypass", "Credential theft"],
        "mitigations": ["Strong authentication", "Multi-factor authentication", "Digital certificates"]
    },
    "Tampering": {
        "description": "Modifying data or code",
        "examples": ["Data corruption", "Code injection", "Configuration changes"],
        "mitigations": ["Digital signatures", "Access controls", "Input validation"]
    },
    "Repudiation": {
        "description": "Claiming to have not performed an action",
        "examples": ["Denying transactions", "Log tampering", "Non-repudiation issues"],
        "mitigations": ["Digital signatures", "Audit logs", "Timestamps"]
    },
    "Information_Disclosure": {
        "description": "Exposing information to unauthorized individuals",
        "examples": ["Data leaks", "Information exposure", "Privacy violations"],
        "mitigations": ["Encryption", "Access controls", "Data classification"]
    },
    "Denial_of_Service": {
        "description": "Denying service to valid users",
        "examples": ["Resource exhaustion", "Service disruption", "Availability attacks"],
        "mitigations": ["Rate limiting", "Resource monitoring", "Redundancy"]
    },
    "Elevation_of_Privilege": {
        "description": "Gaining capabilities without proper authorization",
        "examples": ["Admin access", "Privilege escalation", "Authorization bypass"],
        "mitigations": ["Principle of least privilege", "Role-based access", "Regular audits"]
    }
}

# Risk Scoring Matrix
RISK_MATRIX = {
    "probability": {
        "very_low": 0.1,
        "low": 0.3,
        "medium": 0.5,
        "high": 0.7,
        "very_high": 0.9
    },
    "impact": {
        "negligible": 1,
        "minor": 2,
        "moderate": 3,
        "major": 4,
        "severe": 5
    }
}

# Compliance Framework Mappings
FRAMEWORK_MAPPINGS = {
    SecurityFramework.NIST_CSF: {
        "identify": ["Asset Management", "Business Environment", "Governance"],
        "protect": ["Access Control", "Awareness and Training", "Data Security"],
        "detect": ["Anomalies and Events", "Security Continuous Monitoring"],
        "respond": ["Response Planning", "Communications", "Analysis"],
        "recover": ["Recovery Planning", "Improvements", "Communications"]
    },
    SecurityFramework.OWASP_TOP_10: [
        "Broken Access Control",
        "Cryptographic Failures",
        "Injection",
        "Insecure Design",
        "Security Misconfiguration",
        "Vulnerable and Outdated Components",
        "Identification and Authentication Failures",
        "Software and Data Integrity Failures",
        "Security Logging and Monitoring Failures",
        "Server-Side Request Forgery"
    ],
    SecurityFramework.OWASP_LLM_TOP_10: [
        "LLM01: Prompt Injection",
        "LLM02: Insecure Output Handling",
        "LLM03: Training Data Poisoning",
        "LLM04: Model Denial of Service",
        "LLM05: Supply Chain Vulnerabilities",
        "LLM06: Sensitive Information Disclosure",
        "LLM07: Insecure Plugin Design",
        "LLM08: Excessive Agency",
        "LLM09: Overreliance",
        "LLM10: Model Theft"
    ]
}
