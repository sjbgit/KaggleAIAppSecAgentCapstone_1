"""
Compliance Agent for security framework mapping and regulatory compliance analysis.

This agent specializes in:
- NIST Cybersecurity Framework mapping
- ISO 27001 compliance assessment
- OWASP Top 10 vulnerability mapping
- SOC2 compliance validation
- CIS Controls alignment
"""

import asyncio
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set, Tuple
from dataclasses import dataclass
from enum import Enum

from src.core.agent_framework import BaseAgent, AgentError
from src.core.config import get_config, SecurityFramework
from src.core.models import (
    AgentRequest, AgentResponse, Threat, Control,
    Severity, ThreatCategory
)


class ComplianceStatus(str, Enum):
    """Compliance assessment status levels."""
    COMPLIANT = "compliant"
    PARTIALLY_COMPLIANT = "partially_compliant"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


@dataclass
class ComplianceAssessment:
    """Compliance assessment result for a specific control or requirement."""
    framework: SecurityFramework
    control_id: str
    control_name: str
    description: str
    status: ComplianceStatus
    score: float  # 0.0 to 1.0
    evidence: List[str]
    gaps: List[str]
    recommendations: List[str]
    maturity_level: str
    assessment_date: datetime
    assessor: str


class ComplianceAgent(BaseAgent):
    """
    Agent specialized in compliance mapping and regulatory analysis.

    Capabilities:
    - Multi-framework compliance assessment
    - Gap analysis and remediation recommendations
    - Control effectiveness evaluation
    - Regulatory mapping and alignment
    - Compliance reporting and documentation
    """

    def __init__(self, config=None, logger=None):
        """Initialize the compliance agent."""
        if config is None:
            system_config = get_config()
            config = system_config.compliance_agent

        super().__init__(config, logger)

        # Framework mappings and templates
        self.framework_mappings = self._load_framework_mappings()
        self.control_templates = self._load_control_templates()
        self.compliance_cache: Dict[str, ComplianceAssessment] = {}

        # Assessment configuration
        self.assessment_criteria = self._initialize_assessment_criteria()

    def _initialize_tools(self) -> None:
        """Initialize compliance-specific tools."""
        self.register_tool("nist_csf_assessment", self._nist_csf_assessment)
        self.register_tool("owasp_mapping", self._owasp_mapping)
        self.register_tool("owasp_llm_assessment", self._owasp_llm_assessment)
        self.register_tool("iso27001_assessment", self._iso27001_assessment)
        self.register_tool("soc2_compliance", self._soc2_compliance)
        self.register_tool("cis_controls_mapping", self._cis_controls_mapping)
        self.register_tool("compliance_gap_analysis",
                           self._compliance_gap_analysis)
        self.register_tool("control_effectiveness",
                           self._control_effectiveness)
        self.register_tool("maturity_assessment", self._maturity_assessment)

    async def process_request(self, request: AgentRequest) -> AgentResponse:
        """
        Process compliance analysis requests.

        Supported task types:
        - framework_assessment: Assess compliance with specific framework
        - multi_framework_analysis: Analyze across multiple frameworks
        - gap_analysis: Identify compliance gaps
        - control_mapping: Map threats to framework controls
        - compliance_report: Generate comprehensive compliance report
        """
        try:
            task_type = request.task_type
            input_data = request.input_data

            if task_type == "framework_assessment":
                result = await self._framework_assessment(input_data)
            elif task_type == "multi_framework_analysis":
                result = await self._multi_framework_analysis(input_data)
            elif task_type == "gap_analysis":
                result = await self._gap_analysis(input_data)
            elif task_type == "control_mapping":
                result = await self._control_mapping(input_data)
            elif task_type == "compliance_report":
                result = await self._compliance_report(input_data)
            else:
                raise AgentError(f"Unsupported task type: {task_type}")

            self.log_activity(
                f"Completed {task_type}",
                {"frameworks": input_data.get("frameworks", []),
                 "controls_assessed": len(result.get("assessments", []))}
            )

            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=True,
                result=result,
                processing_time=0.0
            )

        except Exception as e:
            self.logger.error(f"Compliance analysis failed: {str(e)}")
            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=False,
                error=str(e),
                processing_time=0.0
            )

    def _load_framework_mappings(self) -> Dict[SecurityFramework, Dict[str, Any]]:
        """Load framework mappings and control structures."""
        return {
            SecurityFramework.NIST_CSF: {
                "functions": {
                    "identify": ["ID.AM", "ID.BE", "ID.GV", "ID.RA", "ID.RM", "ID.SC"],
                    "protect": ["PR.AC", "PR.AT", "PR.DS", "PR.IP", "PR.MA", "PR.PT"],
                    "detect": ["DE.AE", "DE.CM", "DE.DP"],
                    "respond": ["RS.RP", "RS.CO", "RS.AN", "RS.MI", "RS.IM"],
                    "recover": ["RC.RP", "RC.IM", "RC.CO"]
                },
                "categories": {
                    "ID.AM": "Asset Management",
                    "ID.BE": "Business Environment",
                    "ID.GV": "Governance",
                    "PR.AC": "Access Control",
                    "PR.DS": "Data Security",
                    "DE.AE": "Anomalies and Events",
                    "DE.CM": "Continuous Monitoring"
                }
            },
            SecurityFramework.OWASP_TOP_10: {
                "categories": {
                    "A01": "Broken Access Control",
                    "A02": "Cryptographic Failures",
                    "A03": "Injection",
                    "A04": "Insecure Design",
                    "A05": "Security Misconfiguration",
                    "A06": "Vulnerable and Outdated Components",
                    "A07": "Identification and Authentication Failures",
                    "A08": "Software and Data Integrity Failures",
                    "A09": "Security Logging and Monitoring Failures",
                    "A10": "Server-Side Request Forgery"
                }
            },
            SecurityFramework.OWASP_LLM_TOP_10: {
                "categories": {
                    "LLM01": "Prompt Injection",
                    "LLM02": "Insecure Output Handling",
                    "LLM03": "Training Data Poisoning",
                    "LLM04": "Model Denial of Service",
                    "LLM05": "Supply Chain Vulnerabilities",
                    "LLM06": "Sensitive Information Disclosure",
                    "LLM07": "Insecure Plugin Design",
                    "LLM08": "Excessive Agency",
                    "LLM09": "Overreliance",
                    "LLM10": "Model Theft"
                }
            }
        }

    def _load_control_templates(self) -> Dict[str, Dict[str, Any]]:
        """Load control templates for assessment."""
        return {
            "access_control": {
                "description": "Access control mechanisms and policies",
                "assessment_criteria": [
                    "User identification and authentication",
                    "Authorization mechanisms",
                    "Privilege management",
                    "Access review processes"
                ],
                "evidence_types": ["policies", "procedures", "logs", "reviews"]
            },
            "data_protection": {
                "description": "Data security and privacy controls",
                "assessment_criteria": [
                    "Data classification",
                    "Encryption implementation",
                    "Data handling procedures",
                    "Privacy controls"
                ],
                "evidence_types": ["policies", "technical_configs", "procedures"]
            }
        }

    def _initialize_assessment_criteria(self) -> Dict[str, Dict[str, Any]]:
        """Initialize assessment criteria for different frameworks."""
        return {
            "maturity_levels": {
                "initial": {"score": 1, "description": "Ad-hoc processes"},
                "managed": {"score": 2, "description": "Managed processes"},
                "defined": {"score": 3, "description": "Defined processes"},
                "quantitatively_managed": {"score": 4, "description": "Measured processes"},
                "optimizing": {"score": 5, "description": "Optimized processes"}
            },
            "scoring_criteria": {
                "implementation": 0.4,  # 40% weight
                "documentation": 0.3,   # 30% weight
                "testing": 0.2,         # 20% weight
                "monitoring": 0.1       # 10% weight
            }
        }

    async def _framework_assessment(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Assess compliance with a specific framework.
        """
        framework_name = input_data.get("framework")
        system_components = input_data.get("components", [])
        existing_controls = input_data.get("controls", [])

        if not framework_name:
            raise AgentError("Framework not specified")

        try:
            framework = SecurityFramework(framework_name)
        except ValueError:
            raise AgentError(f"Unsupported framework: {framework_name}")

        # Perform framework-specific assessment
        if framework == SecurityFramework.NIST_CSF:
            assessment_result = await self.use_tool("nist_csf_assessment",
                                                    components=system_components,
                                                    controls=existing_controls
                                                    )
        elif framework == SecurityFramework.OWASP_TOP_10:
            assessment_result = await self.use_tool("owasp_mapping",
                                                    components=system_components,
                                                    controls=existing_controls
                                                    )
        elif framework == SecurityFramework.OWASP_LLM_TOP_10:
            assessment_result = await self.use_tool("owasp_llm_assessment",
                                                    components=system_components,
                                                    controls=existing_controls
                                                    )
        else:
            raise AgentError(f"Assessment not implemented for {framework}")

        # Calculate overall compliance score
        overall_score = self._calculate_overall_compliance_score(
            assessment_result)

        return {
            "framework": framework.value,
            "overall_score": overall_score,
            "compliance_level": self._score_to_compliance_level(overall_score),
            "assessment_details": assessment_result,
            "assessment_date": datetime.now(timezone.utc).isoformat()
        }

    async def _nist_csf_assessment(self, **kwargs) -> Dict[str, Any]:
        """Perform NIST Cybersecurity Framework assessment."""
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])

        nist_functions = self.framework_mappings[SecurityFramework.NIST_CSF]["functions"]
        assessments = {}

        # Assess each NIST function
        for function_name, categories in nist_functions.items():
            function_assessments = []

            for category in categories:
                category_assessment = await self._assess_nist_category(
                    category, components, controls
                )
                function_assessments.append(category_assessment)

            function_score = sum(
                a["score"] for a in function_assessments) / len(function_assessments)

            assessments[function_name] = {
                "score": function_score,
                "status": self._score_to_status(function_score),
                "categories": function_assessments
            }

        return assessments

    async def _assess_nist_category(self, category: str, components: List[Dict],
                                    controls: List[Dict]) -> Dict[str, Any]:
        """Assess a specific NIST CSF category."""
        category_name = self.framework_mappings[SecurityFramework.NIST_CSF]["categories"].get(
            category, category
        )

        # Simplified assessment based on category
        score = 0.7  # Default score
        evidence = [f"Assessment performed for {category_name}"]
        gaps = []
        recommendations = []

        # Basic checks based on available controls
        if controls:
            score += 0.2
            evidence.append(f"Found {len(controls)} controls")
        else:
            gaps.append("No controls identified for this category")
            recommendations.append(f"Implement controls for {category_name}")

        return {
            "category_id": category,
            "category_name": category_name,
            "score": min(1.0, score),
            "status": self._score_to_status(score),
            "evidence": evidence,
            "gaps": gaps,
            "recommendations": recommendations
        }

    def _calculate_overall_compliance_score(self, assessment_result: Dict[str, Any]) -> float:
        """Calculate overall compliance score."""
        if not assessment_result:
            return 0.0

        scores = []
        for function_data in assessment_result.values():
            if isinstance(function_data, dict) and "score" in function_data:
                scores.append(function_data["score"])

        return sum(scores) / len(scores) if scores else 0.0

    def _score_to_compliance_level(self, score: float) -> str:
        """Convert score to compliance level description."""
        if score >= 0.9:
            return "High Compliance"
        elif score >= 0.7:
            return "Moderate Compliance"
        elif score >= 0.5:
            return "Low Compliance"
        else:
            return "Minimal Compliance"

    def _score_to_status(self, score: float) -> ComplianceStatus:
        """Convert score to compliance status."""
        if score >= 0.9:
            return ComplianceStatus.COMPLIANT
        elif score >= 0.7:
            return ComplianceStatus.PARTIALLY_COMPLIANT
        else:
            return ComplianceStatus.NON_COMPLIANT

    async def _owasp_mapping(self, **kwargs) -> Dict[str, Any]:
        """Map threats to OWASP Top 10 categories."""
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])

        owasp_categories = self.framework_mappings[SecurityFramework.OWASP_TOP_10]["categories"]
        assessments = {}

        for category_id, category_name in owasp_categories.items():
            # Basic assessment for each OWASP category
            score = self._assess_owasp_category(
                category_id, category_name, components, controls)

            assessments[category_id] = {
                "name": category_name,
                "score": score,
                "status": self._score_to_status(score),
                "risk_level": "High" if score < 0.5 else "Medium" if score < 0.8 else "Low"
            }

        return assessments

    def _assess_owasp_category(self, category_id: str, category_name: str,
                               components: List[Dict], controls: List[Dict]) -> float:
        """Assess specific OWASP category."""
        # Simplified assessment based on category type
        category_keywords = {
            "A01": ["access", "authorization", "permission"],
            "A02": ["encrypt", "crypto", "hash"],
            "A03": ["injection", "validation", "sanitization"],
            "A04": ["design", "architecture", "secure"],
            "A05": ["configuration", "default", "hardening"]
        }

        keywords = category_keywords.get(category_id, [])
        if not keywords:
            return 0.6  # Default score

        # Check if controls address this category
        relevant_controls = sum(1 for control in controls
                                if any(keyword in str(control).lower() for keyword in keywords))

        # Simple scoring: more relevant controls = higher score
        score = min(1.0, 0.4 + (relevant_controls * 0.2))
        return score

    async def _multi_framework_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze compliance across multiple frameworks."""
        frameworks = input_data.get("frameworks", [])
        system_components = input_data.get("components", [])
        existing_controls = input_data.get("controls", [])

        results = {}

        for framework_name in frameworks:
            try:
                framework_result = await self._framework_assessment({
                    "framework": framework_name,
                    "components": system_components,
                    "controls": existing_controls
                })
                results[framework_name] = framework_result
            except Exception as e:
                self.logger.warning(
                    f"Failed to assess {framework_name}: {str(e)}")
                results[framework_name] = {"error": str(e)}

        # Calculate cross-framework summary
        summary = self._generate_multi_framework_summary(results)

        return {
            "framework_results": results,
            "summary": summary,
            "total_frameworks": len(frameworks),
            "successful_assessments": len([r for r in results.values() if "error" not in r])
        }

    def _generate_multi_framework_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate summary across multiple framework assessments."""
        successful_results = {k: v for k,
                              v in results.items() if "error" not in v}

        if not successful_results:
            return {"overall_score": 0.0, "compliance_level": "Unknown"}

        # Calculate average score across frameworks
        scores = [result.get("overall_score", 0.0)
                  for result in successful_results.values()]
        avg_score = sum(scores) / len(scores)

        return {
            "overall_score": avg_score,
            "compliance_level": self._score_to_compliance_level(avg_score),
            "framework_scores": {k: v.get("overall_score", 0.0)
                                 for k, v in successful_results.items()},
            "best_framework": max(successful_results.items(),
                                  key=lambda x: x[1].get("overall_score", 0.0))[0] if successful_results else None
        }

    async def _gap_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Perform compliance gap analysis."""
        framework = input_data.get("framework", "nist_csf")
        current_controls = input_data.get("controls", [])
        target_maturity = input_data.get("target_maturity", "managed")

        # Perform current state assessment
        current_assessment = await self._framework_assessment({
            "framework": framework,
            "components": input_data.get("components", []),
            "controls": current_controls
        })

        # Identify gaps
        gaps = self._identify_compliance_gaps(
            current_assessment, target_maturity)

        # Generate remediation plan
        remediation_plan = self._generate_remediation_plan(gaps, framework)

        return {
            "framework": framework,
            "current_score": current_assessment.get("overall_score", 0.0),
            "target_maturity": target_maturity,
            "identified_gaps": gaps,
            "remediation_plan": remediation_plan,
            "estimated_effort": self._estimate_remediation_effort(remediation_plan)
        }

    def _identify_compliance_gaps(self, assessment: Dict[str, Any],
                                  target_maturity: str) -> List[Dict[str, Any]]:
        """Identify specific compliance gaps."""
        gaps = []
        target_score = {"initial": 0.4, "managed": 0.6,
                        "defined": 0.8, "optimized": 0.9}.get(target_maturity, 0.6)

        assessment_details = assessment.get("assessment_details", {})

        for function_name, function_data in assessment_details.items():
            if isinstance(function_data, dict):
                current_score = function_data.get("score", 0.0)
                if current_score < target_score:
                    gaps.append({
                        "area": function_name,
                        "current_score": current_score,
                        "target_score": target_score,
                        "gap_size": target_score - current_score,
                        "priority": "High" if target_score - current_score > 0.3 else "Medium"
                    })

        return sorted(gaps, key=lambda x: x["gap_size"], reverse=True)

    def _generate_remediation_plan(self, gaps: List[Dict[str, Any]],
                                   framework: str) -> List[Dict[str, Any]]:
        """Generate remediation plan for identified gaps."""
        plan = []

        for gap in gaps:
            area = gap["area"]

            # Generate specific recommendations based on area and framework
            recommendations = self._get_area_specific_recommendations(
                area, framework)

            plan.append({
                "area": area,
                "priority": gap["priority"],
                "gap_size": gap["gap_size"],
                "recommendations": recommendations,
                "timeline": self._estimate_timeline(gap["gap_size"], gap["priority"]),
                "resources_needed": self._estimate_resources(area, recommendations)
            })

        return plan

    def _get_area_specific_recommendations(self, area: str, framework: str) -> List[str]:
        """Get specific recommendations for an area."""
        recommendations_map = {
            "identify": [
                "Implement comprehensive asset inventory",
                "Develop business environment documentation",
                "Establish governance framework"
            ],
            "protect": [
                "Enhance access control mechanisms",
                "Implement data protection controls",
                "Develop security awareness training"
            ],
            "detect": [
                "Deploy security monitoring tools",
                "Implement anomaly detection",
                "Establish continuous monitoring"
            ],
            "respond": [
                "Develop incident response procedures",
                "Establish response team",
                "Create communication protocols"
            ],
            "recover": [
                "Develop recovery procedures",
                "Implement backup systems",
                "Create continuity plans"
            ]
        }

        return recommendations_map.get(area, ["Implement appropriate controls for this area"])

    def _estimate_timeline(self, gap_size: float, priority: str) -> str:
        """Estimate timeline for remediation."""
        if priority == "High":
            return "1-3 months" if gap_size > 0.5 else "3-6 months"
        else:
            return "6-12 months"

    def _estimate_resources(self, area: str, recommendations: List[str]) -> Dict[str, Any]:
        """Estimate resources needed for remediation."""
        return {
            "personnel": len(recommendations) * 2,  # Simplified estimate
            "budget_range": "$10K-50K" if len(recommendations) < 3 else "$50K-100K",
            "timeline_weeks": len(recommendations) * 4
        }

    def _estimate_remediation_effort(self, plan: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Estimate overall remediation effort."""
        total_items = len(plan)
        high_priority = len([p for p in plan if p["priority"] == "High"])

        return {
            "total_items": total_items,
            "high_priority_items": high_priority,
            "estimated_duration_months": max(3, total_items * 2),
            "complexity": "High" if high_priority > 3 else "Medium"
        }

    async def _iso27001_assessment(self, **kwargs) -> Dict[str, Any]:
        """
        Perform ISO 27001 compliance assessment.
        """
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])

        # ISO 27001 Annex A control categories
        iso_controls = {
            "A.5": "Information Security Policies",
            "A.6": "Organization of Information Security",
            "A.7": "Human Resource Security",
            "A.8": "Asset Management",
            "A.9": "Access Control",
            "A.10": "Cryptography",
            "A.11": "Physical and Environmental Security",
            "A.12": "Operations Security",
            "A.13": "Communications Security",
            "A.14": "System Acquisition, Development and Maintenance",
            "A.15": "Supplier Relationships",
            "A.16": "Information Security Incident Management",
            "A.17": "Information Security Aspects of Business Continuity Management",
            "A.18": "Compliance"
        }

        assessments = {}

        for control_id, control_name in iso_controls.items():
            # Simple assessment based on available controls
            implementation_score = 0.0

            # Check for relevant controls
            relevant_controls = [
                control for control in controls
                if any(keyword in str(control).lower()
                       for keyword in self._get_iso_keywords(control_id))
            ]

            if relevant_controls:
                implementation_score = min(1.0, len(relevant_controls) * 0.3)
            else:
                implementation_score = 0.2  # Minimum baseline

            assessments[control_id] = {
                "name": control_name,
                "implementation_score": implementation_score,
                "status": self._score_to_status(implementation_score),
                "relevant_controls": len(relevant_controls),
                "recommendations": self._get_iso_recommendations(control_id, implementation_score)
            }

        # Calculate overall ISO 27001 compliance
        overall_score = sum(a["implementation_score"]
                            for a in assessments.values()) / len(assessments)

        return {
            "overall_compliance_score": overall_score,
            "compliance_level": self._score_to_compliance_level(overall_score),
            "control_assessments": assessments,
            "summary": {
                "compliant_controls": len([a for a in assessments.values() if a["status"] == "compliant"]),
                "total_controls": len(assessments),
                "gaps_identified": len([a for a in assessments.values() if a["status"] == "non_compliant"])
            }
        }

    def _get_iso_keywords(self, control_id: str) -> List[str]:
        """Get keywords for ISO 27001 control assessment."""
        keyword_mapping = {
            "A.5": ["policy", "governance"],
            "A.6": ["organization", "management"],
            "A.7": ["personnel", "training", "awareness"],
            "A.8": ["asset", "inventory", "classification"],
            "A.9": ["access", "authentication", "authorization"],
            "A.10": ["encryption", "cryptography", "key"],
            "A.11": ["physical", "environmental", "facility"],
            "A.12": ["operations", "procedure", "backup"],
            "A.13": ["network", "communication", "transfer"],
            "A.14": ["development", "security", "testing"],
            "A.15": ["supplier", "vendor", "third-party"],
            "A.16": ["incident", "response", "reporting"],
            "A.17": ["continuity", "disaster", "recovery"],
            "A.18": ["compliance", "audit", "legal"]
        }
        return keyword_mapping.get(control_id, [])

    def _get_iso_recommendations(self, control_id: str, score: float) -> List[str]:
        """Generate ISO 27001 specific recommendations."""
        if score >= 0.8:
            return [f"Maintain current implementation level for {control_id}"]

        recommendations_mapping = {
            "A.5": ["Develop comprehensive information security policies"],
            "A.8": ["Implement asset inventory and classification system"],
            "A.9": ["Enhance access control mechanisms"],
            "A.10": ["Implement encryption for data protection"],
            "A.12": ["Establish operational security procedures"],
            "A.16": ["Develop incident response procedures"]
        }

        return recommendations_mapping.get(control_id, [f"Improve implementation of {control_id} controls"])

    async def _soc2_compliance(self, **kwargs) -> Dict[str, Any]:
        """
        Perform SOC2 compliance assessment.
        """
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])

        # SOC2 Trust Service Criteria
        soc2_criteria = {
            "CC1": "Control Environment",
            "CC2": "Communication and Information",
            "CC3": "Risk Assessment",
            "CC4": "Monitoring Activities",
            "CC5": "Control Activities",
            "CC6": "Logical and Physical Access Controls",
            "CC7": "System Operations",
            "CC8": "Change Management",
            "CC9": "Risk Mitigation"
        }

        assessments = {}

        for criterion_id, criterion_name in soc2_criteria.items():
            # Assess each SOC2 criterion
            score = self._assess_soc2_criterion(
                criterion_id, components, controls)

            assessments[criterion_id] = {
                "name": criterion_name,
                "score": score,
                "status": self._score_to_status(score),
                "evidence_requirements": self._get_soc2_evidence_requirements(criterion_id),
                "recommendations": self._get_soc2_recommendations(criterion_id, score)
            }

        overall_score = sum(a["score"]
                            for a in assessments.values()) / len(assessments)

        return {
            "overall_compliance_score": overall_score,
            "compliance_level": self._score_to_compliance_level(overall_score),
            "criterion_assessments": assessments,
            "readiness_level": "Ready for audit" if overall_score >= 0.8 else "Requires remediation"
        }

    def _assess_soc2_criterion(self, criterion_id: str, components: List[Dict], controls: List[Dict]) -> float:
        """Assess specific SOC2 criterion."""
        # Basic assessment logic
        base_score = 0.4

        # Check for relevant controls
        relevant_controls = [
            control for control in controls
            if any(keyword in str(control).lower()
                   for keyword in self._get_soc2_keywords(criterion_id))
        ]

        if relevant_controls:
            base_score += min(0.5, len(relevant_controls) * 0.1)

        return min(1.0, base_score)

    def _get_soc2_keywords(self, criterion_id: str) -> List[str]:
        """Get keywords for SOC2 criterion assessment."""
        keyword_mapping = {
            "CC1": ["governance", "oversight", "management"],
            "CC2": ["communication", "information", "reporting"],
            "CC3": ["risk", "assessment", "identification"],
            "CC4": ["monitoring", "review", "surveillance"],
            "CC5": ["control", "procedure", "process"],
            "CC6": ["access", "authentication", "authorization"],
            "CC7": ["operations", "capacity", "availability"],
            "CC8": ["change", "configuration", "deployment"],
            "CC9": ["mitigation", "response", "remediation"]
        }
        return keyword_mapping.get(criterion_id, [])

    def _get_soc2_evidence_requirements(self, criterion_id: str) -> List[str]:
        """Get evidence requirements for SOC2 criterion."""
        evidence_mapping = {
            "CC1": ["Organizational chart", "Board resolutions", "Policy documents"],
            "CC2": ["Communication procedures", "Training records", "Meeting minutes"],
            "CC3": ["Risk assessments", "Risk register", "Risk treatment plans"],
            "CC4": ["Monitoring reports", "Dashboard screenshots", "Review procedures"],
            "CC5": ["Control procedures", "Process documentation", "Control testing"],
            "CC6": ["Access control matrix", "Authentication logs", "User provisioning"],
            "CC7": ["System monitoring", "Capacity reports", "Incident logs"],
            "CC8": ["Change procedures", "Deployment logs", "Configuration management"],
            "CC9": ["Incident response", "Remediation tracking", "Corrective actions"]
        }
        return evidence_mapping.get(criterion_id, ["Standard documentation required"])

    def _get_soc2_recommendations(self, criterion_id: str, score: float) -> List[str]:
        """Generate SOC2 specific recommendations."""
        if score >= 0.8:
            return [f"Maintain documentation and evidence for {criterion_id}"]

        recommendations_mapping = {
            "CC1": ["Establish formal governance structure", "Document control environment"],
            "CC2": ["Improve communication procedures", "Enhance information flow"],
            "CC3": ["Conduct formal risk assessments", "Document risk management process"],
            "CC6": ["Implement strong access controls", "Document user management"],
            "CC7": ["Enhance system monitoring", "Document operational procedures"]
        }

        return recommendations_mapping.get(criterion_id, [f"Improve implementation of {criterion_id}"])

    async def _cis_controls_mapping(self, **kwargs) -> Dict[str, Any]:
        """
        Map system to CIS Controls framework.
        """
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])

        # CIS Controls v8 basic controls
        cis_controls = {
            "1": "Inventory and Control of Enterprise Assets",
            "2": "Inventory and Control of Software Assets",
            "3": "Data Protection",
            "4": "Secure Configuration of Enterprise Assets",
            "5": "Account Management",
            "6": "Access Control Management"
        }

        assessments = {}

        for control_id, control_name in cis_controls.items():
            implementation_score = self._assess_cis_control(
                control_id, components, controls)

            assessments[f"CIS-{control_id}"] = {
                "name": control_name,
                "implementation_score": implementation_score,
                "status": self._score_to_status(implementation_score),
                "safeguards": self._get_cis_safeguards(control_id),
                "recommendations": self._get_cis_recommendations(control_id, implementation_score)
            }

        overall_score = sum(a["implementation_score"]
                            for a in assessments.values()) / len(assessments)

        return {
            "overall_implementation_score": overall_score,
            "maturity_level": self._score_to_compliance_level(overall_score),
            "control_assessments": assessments,
            "implementation_gaps": [
                control_id for control_id, data in assessments.items()
                if data["implementation_score"] < 0.7
            ]
        }

    def _assess_cis_control(self, control_id: str, components: List[Dict], controls: List[Dict]) -> float:
        """Assess specific CIS control implementation."""
        base_score = 0.3

        # Simple assessment based on control type
        relevant_controls = [
            control for control in controls
            if any(keyword in str(control).lower()
                   for keyword in self._get_cis_keywords(control_id))
        ]

        if relevant_controls:
            base_score += min(0.6, len(relevant_controls) * 0.15)

        return min(1.0, base_score)

    def _get_cis_keywords(self, control_id: str) -> List[str]:
        """Get keywords for CIS control assessment."""
        keyword_mapping = {
            "1": ["asset", "inventory", "hardware"],
            "2": ["software", "application", "license"],
            "3": ["data", "protection", "classification"],
            "4": ["configuration", "hardening", "baseline"],
            "5": ["account", "user", "identity"],
            "6": ["access", "privilege", "authorization"]
        }
        return keyword_mapping.get(control_id, [])

    def _get_cis_safeguards(self, control_id: str) -> List[str]:
        """Get CIS safeguards for control."""
        safeguards_mapping = {
            "1": ["Asset inventory", "Asset management", "Asset addressing"],
            "2": ["Software inventory", "Software management", "Software addressing"],
            "3": ["Data classification", "Data handling", "Data disposal"],
            "4": ["Configuration standards", "Configuration management", "Configuration monitoring"],
            "5": ["Account management", "Account monitoring", "Account auditing"],
            "6": ["Access control policy", "Access provisioning", "Access review"]
        }
        return safeguards_mapping.get(control_id, ["Standard safeguards"])

    def _get_cis_recommendations(self, control_id: str, score: float) -> List[str]:
        """Generate CIS control specific recommendations."""
        if score >= 0.8:
            return [f"Maintain current implementation of CIS Control {control_id}"]

        recommendations_mapping = {
            "1": ["Implement automated asset discovery", "Maintain asset inventory"],
            "2": ["Deploy software inventory tools", "Establish software baseline"],
            "3": ["Implement data classification", "Deploy data protection controls"],
            "4": ["Establish configuration baselines", "Deploy configuration monitoring"],
            "5": ["Implement identity management system", "Establish account lifecycle"],
            "6": ["Deploy privilege access management", "Implement access reviews"]
        }

        return recommendations_mapping.get(control_id, [f"Improve CIS Control {control_id} implementation"])

    async def _compliance_gap_analysis(self, **kwargs) -> Dict[str, Any]:
        """
        Perform comprehensive compliance gap analysis.
        """
        frameworks = kwargs.get("frameworks", ["nist_csf"])
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])
        target_maturity = kwargs.get("target_maturity", "managed")

        gap_results = {}

        for framework in frameworks:
            try:
                # Assess current state
                current_assessment = await self._framework_assessment({
                    "framework": framework,
                    "components": components,
                    "controls": controls
                })

                # Identify gaps
                gaps = self._identify_compliance_gaps(
                    current_assessment, target_maturity)

                gap_results[framework] = {
                    "current_score": current_assessment.get("overall_score", 0.0),
                    "target_maturity": target_maturity,
                    "gaps": gaps,
                    "gap_count": len(gaps),
                    "critical_gaps": len([g for g in gaps if g["priority"] == "High"])
                }

            except Exception as e:
                self.logger.warning(
                    f"Gap analysis failed for {framework}: {str(e)}")
                gap_results[framework] = {"error": str(e)}

        # Generate consolidated recommendations
        consolidated_gaps = self._consolidate_gaps(gap_results)

        return {
            "framework_gaps": gap_results,
            "consolidated_analysis": consolidated_gaps,
            "overall_gap_score": self._calculate_overall_gap_score(gap_results),
            "priority_actions": self._get_priority_actions(consolidated_gaps)
        }

    def _consolidate_gaps(self, gap_results: Dict[str, Any]) -> Dict[str, Any]:
        """Consolidate gaps across frameworks."""
        all_gaps = []

        for framework, results in gap_results.items():
            if "gaps" in results:
                for gap in results["gaps"]:
                    gap["framework"] = framework
                    all_gaps.append(gap)

        # Group by area
        area_gaps = {}
        for gap in all_gaps:
            area = gap["area"]
            if area not in area_gaps:
                area_gaps[area] = []
            area_gaps[area].append(gap)

        return {
            "total_gaps": len(all_gaps),
            "areas_affected": len(area_gaps),
            "gap_by_area": area_gaps,
            "highest_impact_areas": sorted(
                area_gaps.keys(),
                key=lambda area: max(g["gap_size"] for g in area_gaps[area]),
                reverse=True
            )[:3]
        }

    def _calculate_overall_gap_score(self, gap_results: Dict[str, Any]) -> float:
        """Calculate overall gap score across frameworks."""
        scores = []

        for results in gap_results.values():
            if "current_score" in results:
                scores.append(results["current_score"])

        return sum(scores) / len(scores) if scores else 0.0

    def _get_priority_actions(self, consolidated_gaps: Dict[str, Any]) -> List[str]:
        """Get priority actions from consolidated gap analysis."""
        priority_actions = []

        highest_impact_areas = consolidated_gaps.get(
            "highest_impact_areas", [])

        for area in highest_impact_areas[:3]:  # Top 3 areas
            priority_actions.append(
                f"Address {area} compliance gaps immediately")

        return priority_actions or ["Conduct detailed compliance assessment"]

    async def _control_effectiveness(self, **kwargs) -> Dict[str, Any]:
        """
        Assess effectiveness of existing controls.
        """
        controls = kwargs.get("controls", [])
        threats = kwargs.get("threats", [])

        if not controls:
            return {"message": "No controls provided for effectiveness assessment"}

        effectiveness_results = []

        for i, control in enumerate(controls):
            effectiveness = self._assess_control_effectiveness(
                control, threats)
            effectiveness_results.append({
                "control_id": f"CTRL-{i+1:03d}",
                "control_description": str(control)[:100] + "..." if len(str(control)) > 100 else str(control),
                "effectiveness_score": effectiveness["score"],
                "effectiveness_level": effectiveness["level"],
                "coverage": effectiveness["coverage"],
                "recommendations": effectiveness["recommendations"]
            })

        # Calculate overall effectiveness
        overall_score = sum(r["effectiveness_score"]
                            for r in effectiveness_results) / len(effectiveness_results)

        return {
            "overall_effectiveness": overall_score,
            "effectiveness_level": self._score_to_compliance_level(overall_score),
            "control_assessments": effectiveness_results,
            "summary": {
                "total_controls": len(controls),
                "effective_controls": len([r for r in effectiveness_results if r["effectiveness_score"] >= 0.7]),
                "ineffective_controls": len([r for r in effectiveness_results if r["effectiveness_score"] < 0.5])
            }
        }

    def _assess_control_effectiveness(self, control: Any, threats: List[Any]) -> Dict[str, Any]:
        """Assess effectiveness of a single control."""
        # Simple effectiveness assessment
        control_text = str(control).lower()

        # Basic effectiveness based on control description
        base_score = 0.5

        # Check if control addresses common security areas
        security_keywords = ["access", "authentication",
                             "encryption", "monitoring", "logging", "validation"]
        keyword_matches = sum(
            1 for keyword in security_keywords if keyword in control_text)

        effectiveness_bonus = min(0.4, keyword_matches * 0.1)
        final_score = min(1.0, base_score + effectiveness_bonus)

        # Determine level
        if final_score >= 0.8:
            level = "Highly Effective"
        elif final_score >= 0.6:
            level = "Moderately Effective"
        elif final_score >= 0.4:
            level = "Partially Effective"
        else:
            level = "Ineffective"

        return {
            "score": final_score,
            "level": level,
            "coverage": f"{int(final_score * 100)}%",
            "recommendations": self._get_effectiveness_recommendations(final_score)
        }

    def _get_effectiveness_recommendations(self, score: float) -> List[str]:
        """Get recommendations for improving control effectiveness."""
        if score >= 0.8:
            return ["Control is effective - maintain current implementation"]
        elif score >= 0.6:
            return ["Consider minor enhancements to improve effectiveness"]
        elif score >= 0.4:
            return ["Significant improvements needed", "Review control implementation"]
        else:
            return ["Control requires major revision", "Consider alternative controls"]

    async def _maturity_assessment(self, **kwargs) -> Dict[str, Any]:
        """
        Assess organizational security maturity.
        """
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])
        processes = kwargs.get("processes", [])

        # Assess maturity across different dimensions
        maturity_dimensions = {
            "governance": self._assess_governance_maturity(controls),
            "risk_management": self._assess_risk_maturity(controls),
            "controls_implementation": self._assess_controls_maturity(controls),
            "monitoring": self._assess_monitoring_maturity(controls),
            "incident_response": self._assess_incident_maturity(controls)
        }

        # Calculate overall maturity
        overall_maturity = sum(maturity_dimensions.values()
                               ) / len(maturity_dimensions)
        maturity_level = self._determine_maturity_level(overall_maturity)

        return {
            "overall_maturity_score": overall_maturity,
            "maturity_level": maturity_level,
            "dimension_scores": maturity_dimensions,
            "maturity_gaps": [
                dim for dim, score in maturity_dimensions.items() if score < 0.6
            ],
            "improvement_roadmap": self._generate_maturity_roadmap(maturity_dimensions, maturity_level)
        }

    def _assess_governance_maturity(self, controls: List[Any]) -> float:
        """Assess governance maturity level."""
        governance_keywords = [
            "policy", "governance", "management", "oversight"]

        relevant_controls = sum(1 for control in controls
                                if any(keyword in str(control).lower() for keyword in governance_keywords))

        return min(1.0, 0.3 + (relevant_controls * 0.2))

    def _assess_risk_maturity(self, controls: List[Any]) -> float:
        """Assess risk management maturity level."""
        risk_keywords = ["risk", "assessment", "mitigation", "treatment"]

        relevant_controls = sum(1 for control in controls
                                if any(keyword in str(control).lower() for keyword in risk_keywords))

        return min(1.0, 0.3 + (relevant_controls * 0.2))

    def _assess_controls_maturity(self, controls: List[Any]) -> float:
        """Assess controls implementation maturity."""
        # Simple assessment based on number and diversity of controls
        control_count = len(controls)

        if control_count == 0:
            return 0.1
        elif control_count < 5:
            return 0.4
        elif control_count < 10:
            return 0.6
        else:
            return 0.8

    def _assess_monitoring_maturity(self, controls: List[Any]) -> float:
        """Assess monitoring maturity level."""
        monitoring_keywords = ["monitor", "log",
                               "alert", "detection", "surveillance"]

        relevant_controls = sum(1 for control in controls
                                if any(keyword in str(control).lower() for keyword in monitoring_keywords))

        return min(1.0, 0.2 + (relevant_controls * 0.25))

    def _assess_incident_maturity(self, controls: List[Any]) -> float:
        """Assess incident response maturity level."""
        incident_keywords = ["incident", "response", "recovery", "contingency"]

        relevant_controls = sum(1 for control in controls
                                if any(keyword in str(control).lower() for keyword in incident_keywords))

        return min(1.0, 0.2 + (relevant_controls * 0.3))

    def _determine_maturity_level(self, score: float) -> str:
        """Determine maturity level description."""
        if score >= 0.9:
            return "Optimizing (Level 5)"
        elif score >= 0.7:
            return "Managed (Level 4)"
        elif score >= 0.5:
            return "Defined (Level 3)"
        elif score >= 0.3:
            return "Repeatable (Level 2)"
        else:
            return "Initial (Level 1)"

    def _generate_maturity_roadmap(self, dimensions: Dict[str, float], current_level: str) -> List[Dict[str, Any]]:
        """Generate roadmap for maturity improvement."""
        roadmap = []

        # Identify lowest scoring dimensions
        sorted_dimensions = sorted(dimensions.items(), key=lambda x: x[1])

        for dimension, score in sorted_dimensions[:3]:  # Focus on lowest 3
            if score < 0.7:  # Needs improvement
                roadmap.append({
                    "dimension": dimension,
                    "current_score": score,
                    "target_improvement": 0.2,
                    "timeline": "6-12 months",
                    "key_actions": self._get_dimension_actions(dimension)
                })

        return roadmap

    def _get_dimension_actions(self, dimension: str) -> List[str]:
        """Get improvement actions for maturity dimension."""
        actions_mapping = {
            "governance": [
                "Establish security governance committee",
                "Develop comprehensive security policies",
                "Implement regular governance reviews"
            ],
            "risk_management": [
                "Implement formal risk assessment process",
                "Develop risk treatment plans",
                "Establish risk monitoring procedures"
            ],
            "controls_implementation": [
                "Conduct controls gap analysis",
                "Prioritize critical control implementations",
                "Establish control testing procedures"
            ],
            "monitoring": [
                "Deploy security monitoring tools",
                "Establish SOC capabilities",
                "Implement automated alerting"
            ],
            "incident_response": [
                "Develop incident response plan",
                "Establish incident response team",
                "Conduct regular IR exercises"
            ]
        }

        return actions_mapping.get(dimension, ["Develop improvement plan for this area"])

    async def _owasp_llm_assessment(self, **kwargs) -> Dict[str, Any]:
        """
        Perform OWASP LLM Top 10 assessment for AI/ML applications.
        """
        components = kwargs.get("components", [])
        controls = kwargs.get("controls", [])

        llm_categories = self.framework_mappings[SecurityFramework.OWASP_LLM_TOP_10]["categories"]
        assessments = {}

        # Check if this appears to be an AI/ML system
        ai_indicators = self._detect_ai_ml_components(components)

        for category_id, category_name in llm_categories.items():
            # Assess each OWASP LLM category
            score = self._assess_llm_category(
                category_id, category_name, components, controls, ai_indicators)

            assessments[category_id] = {
                "name": category_name,
                "score": score,
                "status": self._score_to_status(score),
                "risk_level": "Critical" if score < 0.4 else "High" if score < 0.6 else "Medium" if score < 0.8 else "Low",
                "ai_relevance": self._get_ai_relevance(category_id, ai_indicators),
                "recommendations": self._get_llm_recommendations(category_id, score),
                "attack_vectors": self._get_llm_attack_vectors(category_id),
                "mitigation_strategies": self._get_llm_mitigations(category_id)
            }

        # Calculate AI-specific metrics
        ai_risk_score = self._calculate_ai_risk_score(
            assessments, ai_indicators)

        return {
            "framework": "OWASP LLM Top 10",
            "ai_ml_detected": len(ai_indicators) > 0,
            "ai_indicators": ai_indicators,
            "overall_ai_risk_score": ai_risk_score,
            "assessment_details": assessments,
            "critical_llm_risks": [
                cat_id for cat_id, data in assessments.items()
                if data["risk_level"] in ["Critical", "High"]
            ],
            "ai_security_maturity": self._assess_ai_security_maturity(assessments)
        }

    def _detect_ai_ml_components(self, components: List[Any]) -> List[str]:
        """Detect AI/ML components and technologies in the system."""
        ai_indicators = []

        ai_keywords = [
            "llm", "large language model", "gpt", "bert", "transformer", "neural network",
            "machine learning", "ml", "ai", "artificial intelligence", "model", "inference",
            "training", "dataset", "embedding", "vector", "prompt", "completion",
            "langchain", "openai", "anthropic", "huggingface", "tensorflow", "pytorch",
            "scikit-learn", "jupyter", "notebook", "mlflow", "kubeflow", "sagemaker"
        ]

        for component in components:
            component_str = str(component).lower()
            for keyword in ai_keywords:
                if keyword in component_str:
                    ai_indicators.append(
                        f"AI/ML component detected: {keyword} in {str(component)[:50]}")
                    break

        return list(set(ai_indicators))  # Remove duplicates

    def _assess_llm_category(self, category_id: str, category_name: str,
                             components: List[Any], controls: List[Any],
                             ai_indicators: List[str]) -> float:
        """Assess specific OWASP LLM category."""
        base_score = 0.3  # Lower base score for AI risks

        # If no AI components detected, some risks are not applicable
        if not ai_indicators:
            if category_id in ["LLM01", "LLM02", "LLM03", "LLM04", "LLM09", "LLM10"]:
                return 0.9  # Not applicable = low risk

        # Category-specific assessment logic
        category_keywords = {
            "LLM01": ["input validation", "sanitization", "prompt filtering", "content filtering"],
            "LLM02": ["output validation", "response filtering", "content moderation"],
            "LLM03": ["data validation", "training security", "data integrity"],
            "LLM04": ["rate limiting", "resource monitoring", "dos protection"],
            "LLM05": ["supply chain", "dependency scanning", "model provenance"],
            "LLM06": ["data protection", "privacy", "pii detection", "anonymization"],
            "LLM07": ["plugin security", "api security", "integration security"],
            "LLM08": ["access control", "authorization", "permission management"],
            "LLM09": ["human oversight", "validation", "review process"],
            "LLM10": ["model protection", "intellectual property", "access control"]
        }

        keywords = category_keywords.get(category_id, [])

        # Check if controls address this LLM category
        relevant_controls = sum(1 for control in controls
                                if any(keyword in str(control).lower() for keyword in keywords))

        # AI-specific scoring (stricter for AI risks)
        if relevant_controls == 0:
            score = base_score
        elif relevant_controls == 1:
            score = base_score + 0.2
        elif relevant_controls == 2:
            score = base_score + 0.4
        else:
            score = base_score + 0.5

        # Adjust score based on AI system maturity
        if len(ai_indicators) > 3:  # Complex AI system
            score = max(0.1, score - 0.1)  # Higher risk

        return min(1.0, score)

    def _get_ai_relevance(self, category_id: str, ai_indicators: List[str]) -> str:
        """Get AI relevance level for each category."""
        if not ai_indicators:
            return "Not Applicable - No AI components detected"

        relevance_map = {
            "LLM01": "Critical - Direct prompt injection risk",
            "LLM02": "High - Output validation essential",
            "LLM03": "High - Training data security critical",
            "LLM04": "Medium - Resource exhaustion possible",
            "LLM05": "High - AI supply chain risks",
            "LLM06": "Critical - AI models may expose sensitive data",
            "LLM07": "Medium - Plugin/integration security",
            "LLM08": "High - AI agent authorization risks",
            "LLM09": "Medium - Human oversight needed",
            "LLM10": "High - Model intellectual property protection"
        }

        return relevance_map.get(category_id, "Medium - General AI security concern")

    def _get_llm_recommendations(self, category_id: str, score: float) -> List[str]:
        """Get specific recommendations for OWASP LLM categories."""
        if score >= 0.8:
            return [f"Maintain current {category_id} security controls"]

        recommendations_map = {
            "LLM01": [
                "Implement robust input validation and sanitization",
                "Deploy prompt injection detection mechanisms",
                "Use structured prompts with clear boundaries",
                "Implement content filtering for user inputs"
            ],
            "LLM02": [
                "Validate and sanitize all model outputs",
                "Implement output content filtering",
                "Use structured output formats",
                "Deploy response monitoring systems"
            ],
            "LLM03": [
                "Secure training data pipelines",
                "Implement data validation and integrity checks",
                "Monitor for data poisoning attempts",
                "Use trusted data sources only"
            ],
            "LLM04": [
                "Implement rate limiting for model requests",
                "Monitor resource usage and set limits",
                "Deploy DDoS protection mechanisms",
                "Use request queuing and throttling"
            ],
            "LLM05": [
                "Audit AI/ML supply chain dependencies",
                "Verify model and data provenance",
                "Implement dependency scanning",
                "Use trusted AI/ML platforms and libraries"
            ],
            "LLM06": [
                "Implement PII detection and redaction",
                "Use differential privacy techniques",
                "Deploy data anonymization controls",
                "Monitor for data leakage in outputs"
            ],
            "LLM07": [
                "Secure all AI system integrations",
                "Implement plugin security reviews",
                "Use secure API design principles",
                "Deploy integration monitoring"
            ],
            "LLM08": [
                "Implement strict access controls for AI agents",
                "Limit AI system permissions and capabilities",
                "Deploy authorization boundaries",
                "Monitor AI agent activities"
            ],
            "LLM09": [
                "Establish human oversight processes",
                "Implement human-in-the-loop workflows",
                "Deploy confidence scoring systems",
                "Create review and validation procedures"
            ],
            "LLM10": [
                "Protect model intellectual property",
                "Implement model access controls",
                "Deploy model theft detection",
                "Use model watermarking techniques"
            ]
        }

        return recommendations_map.get(category_id, [f"Improve {category_id} security controls"])

    def _get_llm_attack_vectors(self, category_id: str) -> List[str]:
        """Get attack vectors for each LLM category."""
        attack_vectors_map = {
            "LLM01": [
                "Malicious prompt injection",
                "Jailbreaking attempts",
                "Context manipulation",
                "System prompt override"
            ],
            "LLM02": [
                "Output manipulation",
                "Insecure output processing",
                "Cross-site scripting via outputs",
                "Command injection through outputs"
            ],
            "LLM03": [
                "Training data poisoning",
                "Backdoor insertion",
                "Data corruption attacks",
                "Model bias injection"
            ],
            "LLM04": [
                "Resource exhaustion attacks",
                "Model overload",
                "Computational DoS",
                "Memory exhaustion"
            ],
            "LLM05": [
                "Compromised dependencies",
                "Malicious model packages",
                "Supply chain infiltration",
                "Tainted datasets"
            ],
            "LLM06": [
                "Information extraction attacks",
                "Model inversion",
                "Membership inference",
                "Training data extraction"
            ],
            "LLM07": [
                "Malicious plugins",
                "Insecure integrations",
                "API exploitation",
                "Third-party vulnerabilities"
            ],
            "LLM08": [
                "Privilege escalation",
                "Unauthorized actions",
                "Agent manipulation",
                "Permission bypass"
            ],
            "LLM09": [
                "Human override bypass",
                "Automated decision errors",
                "Trust exploitation",
                "Review process bypass"
            ],
            "LLM10": [
                "Model extraction attacks",
                "Intellectual property theft",
                "Model replication",
                "API abuse for model copying"
            ]
        }

        return attack_vectors_map.get(category_id, ["General security threats"])

    def _get_llm_mitigations(self, category_id: str) -> List[str]:
        """Get mitigation strategies for each LLM category."""
        mitigations_map = {
            "LLM01": [
                "Input sanitization and validation",
                "Prompt engineering best practices",
                "Content filtering systems",
                "Structured prompt templates"
            ],
            "LLM02": [
                "Output validation frameworks",
                "Response sanitization",
                "Content moderation APIs",
                "Structured output schemas"
            ],
            "LLM03": [
                "Data integrity validation",
                "Secure data pipelines",
                "Training data auditing",
                "Differential privacy implementation"
            ],
            "LLM04": [
                "Rate limiting and throttling",
                "Resource monitoring systems",
                "Request queuing mechanisms",
                "Circuit breaker patterns"
            ],
            "LLM05": [
                "Dependency scanning tools",
                "Supply chain auditing",
                "Trusted source verification",
                "Model provenance tracking"
            ],
            "LLM06": [
                "Privacy-preserving techniques",
                "PII detection systems",
                "Data anonymization tools",
                "Output monitoring solutions"
            ],
            "LLM07": [
                "Secure integration patterns",
                "API security frameworks",
                "Plugin sandboxing",
                "Third-party security reviews"
            ],
            "LLM08": [
                "Principle of least privilege",
                "Access control frameworks",
                "Permission boundaries",
                "Activity monitoring systems"
            ],
            "LLM09": [
                "Human-in-the-loop systems",
                "Confidence thresholds",
                "Validation workflows",
                "Override mechanisms"
            ],
            "LLM10": [
                "Model access controls",
                "API rate limiting",
                "Watermarking techniques",
                "Intellectual property protection"
            ]
        }

        return mitigations_map.get(category_id, ["Standard security controls"])

    def _calculate_ai_risk_score(self, assessments: Dict[str, Any], ai_indicators: List[str]) -> float:
        """Calculate overall AI risk score."""
        if not ai_indicators:
            return 0.1  # Low risk if no AI detected

        # Weight critical AI risks higher
        critical_categories = ["LLM01", "LLM02", "LLM03", "LLM06", "LLM08"]

        total_score = 0.0
        weighted_count = 0

        for cat_id, assessment in assessments.items():
            weight = 2.0 if cat_id in critical_categories else 1.0
            # Higher risk = lower score
            total_score += (1.0 - assessment["score"]) * weight
            weighted_count += weight

        return (total_score / weighted_count) if weighted_count > 0 else 0.0

    def _assess_ai_security_maturity(self, assessments: Dict[str, Any]) -> Dict[str, Any]:
        """Assess AI security maturity level."""
        scores = [assessment["score"] for assessment in assessments.values()]
        avg_score = sum(scores) / len(scores) if scores else 0.0

        if avg_score >= 0.8:
            maturity_level = "Advanced"
        elif avg_score >= 0.6:
            maturity_level = "Intermediate"
        elif avg_score >= 0.4:
            maturity_level = "Basic"
        else:
            maturity_level = "Initial"

        return {
            "maturity_level": maturity_level,
            "maturity_score": avg_score,
            "strong_areas": [
                cat_id for cat_id, data in assessments.items()
                if data["score"] >= 0.7
            ],
            "improvement_areas": [
                cat_id for cat_id, data in assessments.items()
                if data["score"] < 0.5
            ]
        }
