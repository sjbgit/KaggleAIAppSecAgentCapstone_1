"""
Core data models for the Threat Modeling Agent system.

This module defines the fundamental data structures used throughout the system
for threat modeling, risk assessment, and security analysis.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Any, Union
from uuid import UUID, uuid4
from enum import Enum
from pydantic import BaseModel, Field, validator
from src.core.config import ThreatModelingFramework, SecurityFramework


class Severity(str, Enum):
    """Threat severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "info"


class RiskLevel(str, Enum):
    """Risk assessment levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NEGLIGIBLE = "negligible"


class AssetType(str, Enum):
    """Types of assets in the system."""
    APPLICATION = "application"
    DATABASE = "database"
    API = "api"
    NETWORK = "network"
    INFRASTRUCTURE = "infrastructure"
    DATA = "data"
    PERSONNEL = "personnel"


class ThreatCategory(str, Enum):
    """STRIDE threat categories."""
    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"


class ModelStatus(str, Enum):
    """Status of threat model."""
    DRAFT = "draft"
    IN_PROGRESS = "in_progress"
    REVIEW = "review"
    APPROVED = "approved"
    ARCHIVED = "archived"


# Base Models
class BaseEntity(BaseModel):
    """Base entity with common fields."""
    id: UUID = Field(default_factory=uuid4)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc))

    class Config:
        """Pydantic configuration."""
        json_encoders = {
            datetime: lambda dt: dt.isoformat(),
            UUID: str
        }


# Asset Models
class Asset(BaseEntity):
    """Represents a system asset."""
    name: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., max_length=1000)
    asset_type: AssetType
    criticality: int = Field(..., ge=1, le=5)  # 1=lowest, 5=highest
    owner: str = Field(..., max_length=100)
    location: Optional[str] = Field(None, max_length=200)
    technologies: List[str] = Field(default_factory=list)
    compliance_requirements: List[SecurityFramework] = Field(
        default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class DataFlow(BaseEntity):
    """Represents data flow between assets."""
    source_asset_id: UUID
    destination_asset_id: UUID
    name: str = Field(..., max_length=200)
    description: str = Field(..., max_length=1000)
    # Public, Internal, Confidential, Restricted
    data_classification: str = Field(..., max_length=50)
    protocol: Optional[str] = Field(None, max_length=50)
    port: Optional[int] = Field(None, ge=1, le=65535)
    is_encrypted: bool = False
    authentication_required: bool = False


# Threat Models
class Threat(BaseEntity):
    """Represents an identified threat."""
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., max_length=2000)
    category: ThreatCategory
    severity: Severity
    likelihood: float = Field(..., ge=0.0, le=1.0)
    impact: int = Field(..., ge=1, le=5)
    affected_assets: List[UUID] = Field(default_factory=list)
    attack_vectors: List[str] = Field(default_factory=list)
    prerequisites: List[str] = Field(default_factory=list)
    cve_references: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)


class Vulnerability(BaseEntity):
    """Represents a system vulnerability."""
    title: str = Field(..., max_length=200)
    description: str = Field(..., max_length=2000)
    cve_id: Optional[str] = Field(None, pattern=r'^CVE-\d{4}-\d{4,}$')
    cvss_score: Optional[float] = Field(None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = None
    severity: Severity
    affected_assets: List[UUID] = Field(default_factory=list)
    remediation_effort: str = Field(..., max_length=50)  # Low, Medium, High
    fix_complexity: str = Field(..., max_length=50)  # Low, Medium, High


class Control(BaseEntity):
    """Represents a security control or mitigation."""
    name: str = Field(..., max_length=200)
    description: str = Field(..., max_length=1000)
    # Preventive, Detective, Corrective
    control_type: str = Field(..., max_length=50)
    # Planned, Implemented, Verified
    implementation_status: str = Field(..., max_length=50)
    # 0=no effect, 1=completely mitigates
    effectiveness: float = Field(..., ge=0.0, le=1.0)
    cost: Optional[str] = Field(None, max_length=50)  # Low, Medium, High
    framework_mappings: Dict[SecurityFramework,
                             List[str]] = Field(default_factory=dict)
    addresses_threats: List[UUID] = Field(default_factory=list)
    addresses_vulnerabilities: List[UUID] = Field(default_factory=list)


class RiskAssessment(BaseEntity):
    """Risk assessment for a threat-vulnerability pair."""
    threat_id: UUID
    vulnerability_id: Optional[UUID] = None
    asset_id: UUID
    inherent_risk: RiskLevel
    residual_risk: RiskLevel
    risk_score: float = Field(..., ge=0.0, le=25.0)  # likelihood * impact
    business_impact: str = Field(..., max_length=1000)
    likelihood_justification: str = Field(..., max_length=1000)
    impact_justification: str = Field(..., max_length=1000)
    applied_controls: List[UUID] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)


# Main Threat Model
class ThreatModel(BaseEntity):
    """Complete threat model for a system."""
    name: str = Field(..., max_length=200)
    description: str = Field(..., max_length=2000)
    version: str = Field(..., max_length=20)
    status: ModelStatus = ModelStatus.DRAFT
    framework: ThreatModelingFramework = ThreatModelingFramework.STRIDE

    # System Information
    system_description: str = Field(..., max_length=5000)
    system_owner: str = Field(..., max_length=100)
    business_context: str = Field(..., max_length=2000)
    compliance_requirements: List[SecurityFramework] = Field(
        default_factory=list)

    # Model Components
    assets: List[Asset] = Field(default_factory=list)
    data_flows: List[DataFlow] = Field(default_factory=list)
    threats: List[Threat] = Field(default_factory=list)
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    controls: List[Control] = Field(default_factory=list)
    risk_assessments: List[RiskAssessment] = Field(default_factory=list)

    # Analysis Results
    overall_risk_rating: Optional[RiskLevel] = None
    total_threats_identified: int = 0
    critical_risks: int = 0
    high_risks: int = 0
    medium_risks: int = 0
    low_risks: int = 0

    # Metadata
    analyst: Optional[str] = Field(None, max_length=100)
    review_date: Optional[datetime] = None
    next_review_date: Optional[datetime] = None
    tags: List[str] = Field(default_factory=list)

    @validator('next_review_date')
    def validate_review_dates(cls, v, values):
        """Ensure next review date is after review date."""
        if v and 'review_date' in values and values['review_date']:
            if v <= values['review_date']:
                raise ValueError('Next review date must be after review date')
        return v


# Agent Communication Models
class AgentRequest(BaseModel):
    """Request sent to an agent."""
    request_id: UUID = Field(default_factory=uuid4)
    agent_name: str
    task_type: str
    input_data: Dict[str, Any]
    context: Optional[Dict[str, Any]] = None
    priority: int = Field(default=1, ge=1, le=5)
    timeout: int = Field(default=30, gt=0)


class AgentResponse(BaseModel):
    """Response from an agent."""
    request_id: UUID
    agent_name: str
    success: bool
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    processing_time: float
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc))


class AgentSession(BaseEntity):
    """Represents an agent analysis session."""
    session_name: str = Field(..., max_length=200)
    threat_model_id: UUID
    participating_agents: List[str] = Field(default_factory=list)
    session_status: str = Field(default="active")  # active, completed, failed
    start_time: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc))
    end_time: Optional[datetime] = None
    results: Dict[str, Any] = Field(default_factory=dict)
    logs: List[str] = Field(default_factory=list)


# Analysis Request/Response Models
class ThreatAnalysisRequest(BaseModel):
    """Request for threat analysis."""
    system_description: str = Field(..., max_length=5000)
    assets: List[Asset]
    data_flows: List[DataFlow]
    framework: ThreatModelingFramework = ThreatModelingFramework.STRIDE
    focus_areas: Optional[List[str]] = None
    exclude_categories: Optional[List[ThreatCategory]] = None


class ThreatAnalysisResult(BaseModel):
    """Result of threat analysis."""
    identified_threats: List[Threat]
    threat_summary: Dict[ThreatCategory, int]
    recommendations: List[str]
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    analysis_notes: str


class ComplianceAnalysisRequest(BaseModel):
    """Request for compliance analysis."""
    threat_model: ThreatModel
    target_frameworks: List[SecurityFramework]
    compliance_context: Optional[str] = None


class ComplianceAnalysisResult(BaseModel):
    """Result of compliance analysis."""
    framework_assessments: Dict[SecurityFramework, Dict[str, Any]]
    gap_analysis: List[str]
    recommended_controls: List[Control]
    compliance_score: Dict[SecurityFramework, float]
    priority_actions: List[str]


# Reporting Models
class ReportSection(BaseModel):
    """A section of a threat model report."""
    title: str
    content: str
    subsections: List['ReportSection'] = Field(default_factory=list)
    charts: List[Dict[str, Any]] = Field(default_factory=list)
    tables: List[Dict[str, Any]] = Field(default_factory=list)


class ThreatModelReport(BaseModel):
    """Complete threat model report."""
    threat_model_id: UUID
    report_type: str  # executive, technical, compliance
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc))
    generated_by: str
    title: str
    executive_summary: str
    sections: List[ReportSection] = Field(default_factory=list)
    appendices: List[ReportSection] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


# Update forward references
ReportSection.model_rebuild()
