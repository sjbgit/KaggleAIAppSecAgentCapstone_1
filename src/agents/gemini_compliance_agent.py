"""
Enhanced Compliance Agent using Google Gemini 2.0 Flash
Implements intelligent compliance assessment across multiple frameworks
"""

import json
import re
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

try:
    from google import genai
    from google.genai import types
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False
    print("Warning: Google GenAI not available. Install with: pip install google-genai")

from src.core.agent_framework import BaseAgent, AgentError
from src.core.config import get_config
from src.core.models import AgentRequest, AgentResponse


class GeminiComplianceAgent(BaseAgent):
    """
    Gemini-powered Compliance Agent for intelligent regulatory assessment.

    Capabilities:
    - Multi-framework compliance analysis (NIST, SOC2, ISO 27001, GDPR, etc.)
    - AI-enhanced gap analysis
    - Contextual compliance recommendations
    - Regulatory mapping and correlation
    - Automated compliance reporting
    """

    def __init__(self, config=None, logger=None):
        """Initialize the Gemini-powered compliance agent."""
        if config is None:
            system_config = get_config()
            config = system_config.compliance_agent

        super().__init__(config, logger)

        if not GEMINI_AVAILABLE:
            raise AgentError(
                "Google GenAI library not available. Please install with: pip install google-genai")

        # Initialize Gemini client
        self._initialize_gemini()

        self.name = "compliance_agent"
        self.description = "Gemini-powered compliance and regulatory assessment specialist"

    def _initialize_gemini(self):
        """Initialize the Gemini client with proper configuration."""
        try:
            # Configure Gemini client
            genai.configure(api_key=self._get_api_key())

            # Initialize the model
            self.model = genai.GenerativeModel(
                model_name="gemini-2.0-flash-exp",
                generation_config=types.GenerationConfig(
                    temperature=0.2,  # Low temperature for consistent compliance analysis
                    top_p=0.9,
                    top_k=40,
                    max_output_tokens=4096,
                    response_mime_type="application/json",
                )
            )

            self.logger.info(
                "Initialized GeminiComplianceAgent with model: gemini-2.0-flash-exp")

        except Exception as e:
            self.logger.error(f"Failed to initialize Gemini client: {e}")
            raise AgentError(f"Gemini initialization failed: {e}")

    def _get_api_key(self) -> str:
        """Get API key from environment variables."""
        import os
        api_key = os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY')
        if not api_key:
            raise AgentError(
                "No Gemini API key found. Please set GEMINI_API_KEY or GOOGLE_API_KEY environment variable.")
        return api_key

    async def process_request(self, request: AgentRequest) -> AgentResponse:
        """Process compliance assessment requests using Gemini AI."""
        try:
            task_type = request.task_type
            input_data = request.input_data

            if task_type == "assess_compliance":
                result = await self._assess_compliance(input_data)
            elif task_type == "gap_analysis":
                result = await self._gap_analysis(input_data)
            elif task_type == "framework_mapping":
                result = await self._framework_mapping(input_data)
            elif task_type == "compliance_recommendations":
                result = await self._compliance_recommendations(input_data)
            else:
                raise AgentError(f"Unsupported task type: {task_type}")

            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=True,
                result=result,
                processing_time=0.0
            )

        except Exception as e:
            self.logger.error(f"Compliance assessment failed: {str(e)}")
            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=False,
                error=str(e),
                processing_time=0.0
            )

    async def _assess_compliance(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Comprehensive compliance assessment using Gemini AI."""

        system_description = input_data.get("system_description", "")
        frameworks = input_data.get("frameworks", ["NIST CSF"])
        threats = input_data.get("threats", [])
        controls = input_data.get("existing_controls", [])
        analysis_depth = input_data.get("analysis_depth", "standard")

        # Define depth-specific analysis guidance
        depth_guidance = {
            "comprehensive": "Perform exhaustive compliance analysis across ALL framework controls with detailed gap analysis, implementation roadmaps, and cross-framework correlation mapping.",
            "standard": "Analyze key framework controls with gap identification and standard remediation recommendations.",
            "quick": "Focus on Critical compliance gaps only with essential remediation actions."
        }

        analysis_instruction = depth_guidance.get(
            analysis_depth, depth_guidance['standard'])

        compliance_prompt = f"""
        You are an expert compliance analyst with deep knowledge of cybersecurity frameworks and regulations.
        
        ANALYSIS DEPTH: {analysis_instruction}
        
        Assess the compliance posture of this system against the specified frameworks.

        SYSTEM DESCRIPTION:
        {system_description}

        TARGET FRAMEWORKS:
        {', '.join(frameworks)}

        IDENTIFIED THREATS:
        {json.dumps(threats, indent=2)}

        EXISTING CONTROLS:
        {json.dumps(controls, indent=2)}

        Perform a comprehensive compliance assessment covering:

        1. FRAMEWORK-SPECIFIC ANALYSIS:
           For each framework, evaluate:
           - Current compliance percentage
           - Critical gaps and deficiencies
           - Control effectiveness assessment
           - Risk-based prioritization of gaps
           - Implementation complexity and effort

        2. CROSS-FRAMEWORK CORRELATION:
           - Identify overlapping requirements
           - Map common controls across frameworks
           - Highlight conflicting requirements
           - Optimization opportunities

        3. THREAT-BASED COMPLIANCE:
           - Map identified threats to framework controls
           - Assess control coverage for each threat
           - Identify unmitigated risks
           - Recommend additional controls

        4. AI/ML SPECIFIC COMPLIANCE:
           If AI/ML systems are detected, include:
           - AI governance frameworks (NIST AI RMF, EU AI Act)
           - Algorithmic transparency requirements
           - Bias and fairness considerations
           - Data protection for training data
           - Model explainability requirements

        Return detailed JSON:
        {{
            "compliance_assessment": {{
                "frameworks": [
                    {{
                        "framework_name": "string",
                        "compliance_percentage": float,
                        "compliance_status": "Compliant/Partially Compliant/Non-Compliant",
                        "domains": [
                            {{
                                "domain_name": "string",
                                "compliance_percentage": float,
                                "status": "string",
                                "controls_assessed": int,
                                "controls_implemented": int,
                                "critical_gaps": ["string"],
                                "recommendations": ["string"]
                            }}
                        ],
                        "critical_findings": ["string"],
                        "improvement_priority": "High/Medium/Low",
                        "estimated_effort": "string"
                    }}
                ],
                "overall_compliance_score": float,
                "risk_level": "Critical/High/Medium/Low",
                "key_gaps": ["string"],
                "immediate_actions": ["string"],
                "long_term_roadmap": ["string"]
            }},
            "threat_control_mapping": [
                {{
                    "threat_id": "string",
                    "threat_title": "string",
                    "applicable_controls": ["string"],
                    "control_effectiveness": "Effective/Partially Effective/Ineffective",
                    "gaps": ["string"],
                    "recommendations": ["string"]
                }}
            ],
            "regulatory_considerations": {{
                "data_protection": {{
                    "applicable_regulations": ["GDPR", "CCPA", "etc"],
                    "compliance_status": "string",
                    "key_requirements": ["string"],
                    "gaps": ["string"]
                }},
                "industry_specific": {{
                    "sector": "string",
                    "applicable_standards": ["string"],
                    "compliance_requirements": ["string"]
                }},
                "ai_ml_governance": {{
                    "applicable_frameworks": ["string"],
                    "requirements": ["string"],
                    "implementation_status": "string"
                }}
            }},
            "compliance_roadmap": {{
                "phase_1_immediate": {{
                    "timeline": "string",
                    "priority_actions": ["string"],
                    "resource_requirements": ["string"],
                    "expected_outcomes": ["string"]
                }},
                "phase_2_short_term": {{
                    "timeline": "string",
                    "objectives": ["string"],
                    "deliverables": ["string"]
                }},
                "phase_3_long_term": {{
                    "timeline": "string",
                    "strategic_goals": ["string"],
                    "maturity_targets": ["string"]
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(compliance_prompt)
            return self._parse_compliance_response(response)
        except Exception as e:
            self.logger.error(f"Gemini compliance assessment failed: {e}")
            return self._fallback_compliance_assessment(frameworks)

    async def _gap_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Detailed gap analysis using Gemini reasoning."""

        framework = input_data.get("framework", "NIST CSF")
        current_controls = input_data.get("current_controls", [])
        target_maturity = input_data.get("target_maturity", "Managed")

        gap_prompt = f"""
        You are a compliance gap analysis expert. Perform a detailed gap analysis for the {framework} framework.

        CURRENT CONTROLS:
        {json.dumps(current_controls, indent=2)}

        TARGET MATURITY LEVEL: {target_maturity}

        Conduct a thorough gap analysis:

        1. CONTROL-BY-CONTROL ANALYSIS:
           - Current implementation status
           - Maturity level assessment
           - Gap identification and sizing
           - Implementation effort estimation

        2. PRIORITIZATION MATRIX:
           - Risk impact vs implementation effort
           - Quick wins identification
           - Critical gaps requiring immediate attention
           - Dependencies and sequencing

        3. MATURITY ASSESSMENT:
           - Current maturity level per domain
           - Target state definition
           - Maturity progression pathway
           - Capability building requirements

        4. RESOURCE REQUIREMENTS:
           - Budget estimates for gap remediation
           - Skill requirements and training needs
           - Technology investments needed
           - Timeline for implementation

        Return JSON:
        {{
            "gap_analysis": {{
                "framework": "string",
                "current_maturity": "string",
                "target_maturity": "string",
                "overall_gap_score": float,
                "domains": [
                    {{
                        "domain_name": "string",
                        "current_maturity": "string",
                        "target_maturity": "string",
                        "gap_score": float,
                        "critical_gaps": [
                            {{
                                "control_id": "string",
                                "control_name": "string",
                                "current_status": "string",
                                "target_status": "string",
                                "gap_severity": "Critical/High/Medium/Low",
                                "implementation_effort": "string",
                                "estimated_cost": {{"min": int, "max": int}},
                                "dependencies": ["string"],
                                "recommendations": "string"
                            }}
                        ],
                        "improvement_path": ["string"]
                    }}
                ],
                "prioritization_matrix": [
                    {{
                        "gap_id": "string",
                        "risk_impact": "High/Medium/Low",
                        "implementation_effort": "High/Medium/Low",
                        "priority_score": float,
                        "category": "Quick Win/Strategic/Foundation/Nice-to-Have"
                    }}
                ],
                "implementation_roadmap": {{
                    "quick_wins": ["string"],
                    "phase_1": {{"timeline": "string", "objectives": ["string"]}},
                    "phase_2": {{"timeline": "string", "objectives": ["string"]}},
                    "phase_3": {{"timeline": "string", "objectives": ["string"]}}
                }},
                "resource_requirements": {{
                    "total_budget": {{"min": int, "max": int}},
                    "personnel": ["string"],
                    "technology": ["string"],
                    "training": ["string"],
                    "timeline_months": int
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(gap_prompt)
            return self._parse_gap_response(response)
        except Exception as e:
            self.logger.error(f"Gap analysis failed: {e}")
            return self._fallback_gap_analysis(framework)

    async def _framework_mapping(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Multi-framework mapping and correlation."""

        frameworks = input_data.get("frameworks", ["NIST CSF", "ISO 27001"])
        system_context = input_data.get("system_context", {})

        mapping_prompt = f"""
        You are a compliance framework expert. Map and correlate controls across multiple frameworks.

        TARGET FRAMEWORKS: {', '.join(frameworks)}

        SYSTEM CONTEXT:
        {json.dumps(system_context, indent=2)}

        Provide comprehensive framework mapping:

        1. CONTROL CORRELATION MATRIX:
           - Map equivalent controls across frameworks
           - Identify unique requirements per framework
           - Highlight overlapping coverage areas
           - Document control relationships

        2. HARMONIZATION OPPORTUNITIES:
           - Single controls meeting multiple requirements
           - Efficiency gains through unified implementation
           - Shared documentation and evidence
           - Common assessment approaches

        3. CONFLICT RESOLUTION:
           - Identify conflicting requirements
           - Provide resolution recommendations
           - Suggest implementation approaches
           - Risk assessment of conflicts

        4. OPTIMIZATION STRATEGIES:
           - Integrated compliance approach
           - Resource optimization opportunities
           - Assessment consolidation
           - Reporting efficiency gains

        Return JSON:
        {{
            "framework_mapping": {{
                "frameworks_analyzed": ["string"],
                "correlation_matrix": [
                    {{
                        "control_group": "string",
                        "framework_controls": [
                            {{
                                "framework": "string",
                                "control_id": "string",
                                "control_name": "string",
                                "requirement_type": "Mandatory/Recommended/Optional"
                            }}
                        ],
                        "correlation_strength": "Strong/Moderate/Weak",
                        "implementation_approach": "string"
                    }}
                ],
                "harmonization_opportunities": [
                    {{
                        "opportunity_name": "string",
                        "affected_frameworks": ["string"],
                        "efficiency_gain": "High/Medium/Low",
                        "implementation_strategy": "string",
                        "estimated_savings": "string"
                    }}
                ],
                "conflicts": [
                    {{
                        "conflict_area": "string",
                        "conflicting_frameworks": ["string"],
                        "conflict_description": "string",
                        "resolution_approach": "string",
                        "risk_level": "High/Medium/Low"
                    }}
                ],
                "optimization_recommendations": [
                    {{
                        "recommendation": "string",
                        "impact": "High/Medium/Low",
                        "effort": "High/Medium/Low",
                        "timeline": "string"
                    }}
                ]
            }}
        }}
        """

        try:
            response = await self._call_gemini(mapping_prompt)
            return self._parse_mapping_response(response)
        except Exception as e:
            self.logger.error(f"Framework mapping failed: {e}")
            return self._fallback_framework_mapping(frameworks)

    async def _compliance_recommendations(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate actionable compliance recommendations."""

        assessment_results = input_data.get("assessment_results", {})
        business_context = input_data.get("business_context", {})
        constraints = input_data.get("constraints", {})

        recommendations_prompt = f"""
        You are a compliance strategy consultant. Generate actionable recommendations based on assessment results.

        ASSESSMENT RESULTS:
        {json.dumps(assessment_results, indent=2)}

        BUSINESS CONTEXT:
        {json.dumps(business_context, indent=2)}

        CONSTRAINTS:
        {json.dumps(constraints, indent=2)}

        Provide strategic compliance recommendations:

        1. IMMEDIATE ACTIONS (0-3 months):
           - Critical gap remediation
           - Compliance quick wins
           - Risk mitigation priorities
           - Resource mobilization

        2. SHORT-TERM INITIATIVES (3-12 months):
           - Process improvements
           - Technology implementations
           - Training and awareness
           - Documentation updates

        3. LONG-TERM STRATEGY (1-3 years):
           - Maturity advancement
           - Automation opportunities
           - Continuous improvement
           - Strategic positioning

        4. GOVERNANCE ENHANCEMENTS:
           - Policy and procedure updates
           - Roles and responsibilities
           - Oversight mechanisms
           - Performance metrics

        Return JSON:
        {{
            "compliance_recommendations": {{
                "immediate_actions": [
                    {{
                        "action": "string",
                        "priority": "Critical/High/Medium",
                        "effort": "string",
                        "timeline": "string",
                        "resources_needed": ["string"],
                        "success_criteria": "string",
                        "risk_if_delayed": "string"
                    }}
                ],
                "short_term_initiatives": [
                    {{
                        "initiative": "string",
                        "objectives": ["string"],
                        "deliverables": ["string"],
                        "timeline": "string",
                        "budget_estimate": {{"min": int, "max": int}},
                        "success_metrics": ["string"]
                    }}
                ],
                "long_term_strategy": [
                    {{
                        "strategic_goal": "string",
                        "rationale": "string",
                        "implementation_approach": "string",
                        "timeline": "string",
                        "investment_required": "string",
                        "expected_benefits": ["string"]
                    }}
                ],
                "governance_improvements": {{
                    "policy_updates": ["string"],
                    "process_enhancements": ["string"],
                    "training_requirements": ["string"],
                    "monitoring_mechanisms": ["string"]
                }},
                "automation_opportunities": [
                    {{
                        "area": "string",
                        "automation_type": "string",
                        "effort_reduction": "string",
                        "accuracy_improvement": "string",
                        "implementation_complexity": "High/Medium/Low"
                    }}
                ],
                "success_factors": ["string"],
                "potential_obstacles": ["string"],
                "mitigation_strategies": ["string"]
            }}
        }}
        """

        try:
            response = await self._call_gemini(recommendations_prompt)
            return self._parse_recommendations_response(response)
        except Exception as e:
            self.logger.error(f"Compliance recommendations failed: {e}")
            return self._fallback_recommendations()

    async def _call_gemini(self, prompt: str) -> str:
        """Call Gemini API with the given prompt."""
        try:
            response = await self.model.generate_content_async(prompt)
            return response.text
        except Exception as e:
            self.logger.error(f"Gemini API call failed: {e}")
            raise AgentError(f"Gemini API error: {e}")

    def _parse_compliance_response(self, response: str) -> Dict[str, Any]:
        """Parse Gemini compliance response."""
        try:
            if response.strip().startswith('{'):
                return json.loads(response)

            json_match = re.search(r'```json\n(.*?)\n```', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group(1))

            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())

            raise ValueError("No valid JSON found in response")

        except Exception as e:
            self.logger.warning(f"Failed to parse compliance response: {e}")
            return self._create_default_compliance_response()

    def _parse_gap_response(self, response: str) -> Dict[str, Any]:
        """Parse gap analysis response."""
        try:
            if response.strip().startswith('{'):
                return json.loads(response)

            json_match = re.search(r'```json\n(.*?)\n```', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group(1))

            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())

            raise ValueError("No valid JSON found in response")

        except Exception as e:
            self.logger.warning(f"Failed to parse gap response: {e}")
            return self._create_default_gap_response()

    def _parse_mapping_response(self, response: str) -> Dict[str, Any]:
        """Parse framework mapping response."""
        try:
            if response.strip().startswith('{'):
                return json.loads(response)

            json_match = re.search(r'```json\n(.*?)\n```', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group(1))

            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())

            raise ValueError("No valid JSON found in response")

        except Exception as e:
            self.logger.warning(f"Failed to parse mapping response: {e}")
            return self._create_default_mapping_response()

    def _parse_recommendations_response(self, response: str) -> Dict[str, Any]:
        """Parse recommendations response."""
        try:
            if response.strip().startswith('{'):
                return json.loads(response)

            json_match = re.search(r'```json\n(.*?)\n```', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group(1))

            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())

            raise ValueError("No valid JSON found in response")

        except Exception as e:
            self.logger.warning(
                f"Failed to parse recommendations response: {e}")
            return self._create_default_recommendations_response()

    def _fallback_compliance_assessment(self, frameworks: List[str]) -> Dict[str, Any]:
        """Fallback compliance assessment."""
        framework_assessments = []

        for framework in frameworks:
            assessment = {
                "framework_name": framework,
                "compliance_percentage": 65.0,
                "compliance_status": "Partially Compliant",
                "improvement_priority": "Medium"
            }
            framework_assessments.append(assessment)

        return {
            "compliance_assessment": {
                "frameworks": framework_assessments,
                "overall_compliance_score": 65.0,
                "risk_level": "Medium",
                "key_gaps": ["Detailed analysis unavailable"],
                "immediate_actions": ["Review compliance requirements"]
            }
        }

    def _fallback_gap_analysis(self, framework: str) -> Dict[str, Any]:
        """Fallback gap analysis."""
        return {
            "gap_analysis": {
                "framework": framework,
                "current_maturity": "Developing",
                "target_maturity": "Managed",
                "overall_gap_score": 0.35,
                "implementation_roadmap": {
                    "quick_wins": ["Detailed gap analysis unavailable"]
                }
            }
        }

    def _fallback_framework_mapping(self, frameworks: List[str]) -> Dict[str, Any]:
        """Fallback framework mapping."""
        return {
            "framework_mapping": {
                "frameworks_analyzed": frameworks,
                "correlation_matrix": [],
                "harmonization_opportunities": [],
                "optimization_recommendations": [{
                    "recommendation": "Detailed framework mapping unavailable",
                    "impact": "Medium",
                    "effort": "Medium"
                }]
            }
        }

    def _fallback_recommendations(self) -> Dict[str, Any]:
        """Fallback recommendations."""
        return {
            "compliance_recommendations": {
                "immediate_actions": [{
                    "action": "Review compliance posture",
                    "priority": "Medium",
                    "timeline": "1-2 weeks"
                }],
                "success_factors": ["Detailed recommendations unavailable"]
            }
        }

    def _create_default_compliance_response(self) -> Dict[str, Any]:
        """Create default compliance response."""
        return {
            "compliance_assessment": {
                "frameworks": [],
                "overall_compliance_score": 0.0,
                "key_gaps": ["Analysis unavailable"]
            }
        }

    def _create_default_gap_response(self) -> Dict[str, Any]:
        """Create default gap response."""
        return {
            "gap_analysis": {
                "overall_gap_score": 0.0,
                "implementation_roadmap": {
                    "quick_wins": ["Analysis unavailable"]
                }
            }
        }

    def _create_default_mapping_response(self) -> Dict[str, Any]:
        """Create default mapping response."""
        return {
            "framework_mapping": {
                "correlation_matrix": [],
                "optimization_recommendations": []
            }
        }

    def _create_default_recommendations_response(self) -> Dict[str, Any]:
        """Create default recommendations response."""
        return {
            "compliance_recommendations": {
                "immediate_actions": [],
                "success_factors": ["Analysis unavailable"]
            }
        }

    def _initialize_tools(self) -> None:
        """Initialize Gemini compliance analysis tools and capabilities."""
        self.logger.info(
            "Initializing Gemini compliance analysis capabilities")
        # Gemini agents use the AI model directly, no additional tools needed
        pass
