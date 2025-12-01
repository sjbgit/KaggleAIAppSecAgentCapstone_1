"""
Enhanced Threat Intelligence Agent using Google Gemini 2.0 Flash
Implements advanced threat intelligence analysis and correlation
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


class GeminiIntelligenceAgent(BaseAgent):
    """
    Gemini-powered Threat Intelligence Agent for advanced threat analysis.

    Capabilities:
    - AI-enhanced threat intelligence gathering
    - MITRE ATT&CK mapping and correlation
    - Threat actor profiling and attribution
    - Campaign analysis and tracking
    - Contextual threat landscape assessment
    """

    def __init__(self, config=None, logger=None):
        """Initialize the Gemini-powered intelligence agent."""
        if config is None:
            system_config = get_config()
            config = system_config.intelligence_agent

        super().__init__(config, logger)

        if not GEMINI_AVAILABLE:
            raise AgentError(
                "Google GenAI library not available. Please install with: pip install google-genai")

        # Initialize Gemini client
        self._initialize_gemini()

        self.name = "intelligence_agent"
        self.description = "Gemini-powered threat intelligence and analysis specialist"

    def _initialize_gemini(self):
        """Initialize the Gemini client with proper configuration."""
        try:
            # Configure Gemini client
            genai.configure(api_key=self._get_api_key())

            # Initialize the model
            self.model = genai.GenerativeModel(
                model_name="gemini-2.0-flash-exp",
                generation_config=types.GenerationConfig(
                    temperature=0.4,  # Moderate temperature for creative threat analysis
                    top_p=0.95,
                    top_k=40,
                    max_output_tokens=4096,
                    response_mime_type="application/json",
                )
            )

            self.logger.info(
                "Initialized GeminiIntelligenceAgent with model: gemini-2.0-flash-exp")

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
        """Process threat intelligence requests using Gemini AI."""
        try:
            task_type = request.task_type
            input_data = request.input_data

            if task_type == "threat_intelligence":
                result = await self._threat_intelligence_analysis(input_data)
            elif task_type == "mitre_mapping":
                result = await self._mitre_attack_mapping(input_data)
            elif task_type == "threat_actor_profiling":
                result = await self._threat_actor_profiling(input_data)
            elif task_type == "campaign_analysis":
                result = await self._campaign_analysis(input_data)
            elif task_type == "threat_landscape":
                result = await self._threat_landscape_assessment(input_data)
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
            self.logger.error(f"Threat intelligence analysis failed: {str(e)}")
            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=False,
                error=str(e),
                processing_time=0.0
            )

    async def _threat_intelligence_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Comprehensive threat intelligence analysis using Gemini AI."""

        threats = input_data.get("threats", [])
        system_context = input_data.get("system_context", {})
        industry = input_data.get("industry", "Technology")
        geography = input_data.get("geography", "Global")
        analysis_depth = input_data.get("analysis_depth", "standard")

        # Define depth-specific analysis guidance
        depth_guidance = {
            "comprehensive": "Perform exhaustive threat intelligence analysis including full MITRE ATT&CK mapping, detailed threat actor profiling, campaign attribution, IoC generation, and strategic threat landscape assessment.",
            "standard": "Analyze threats with MITRE ATT&CK mapping, threat actor identification, and tactical intelligence recommendations.",
            "quick": "Focus on immediate threat indicators and essential MITRE techniques for Critical threats only."
        }

        analysis_instruction = depth_guidance.get(
            analysis_depth, depth_guidance['standard'])

        intelligence_prompt = f"""
        You are an expert threat intelligence analyst with deep knowledge of the global threat landscape.
        
        ANALYSIS DEPTH: {analysis_instruction}
        
        Provide comprehensive threat intelligence analysis for the identified threats.

        THREATS TO ANALYZE:
        {json.dumps(threats, indent=2)}

        SYSTEM CONTEXT:
        {json.dumps(system_context, indent=2)}

        TARGET INDUSTRY: {industry}
        GEOGRAPHY: {geography}

        Conduct thorough threat intelligence analysis covering:

        1. THREAT ACTOR ATTRIBUTION:
           - Identify likely threat actors for each threat
           - Analyze tactics, techniques, and procedures (TTPs)
           - Assess threat actor capabilities and motivations
           - Provide confidence levels for attributions

        2. MITRE ATT&CK MAPPING:
           - Map threats to MITRE ATT&CK framework
           - Identify specific tactics and techniques
           - Analyze attack chains and kill chains
           - Suggest detection and mitigation strategies

        3. THREAT LANDSCAPE ANALYSIS:
           - Industry-specific threat trends
           - Geographic threat considerations
           - Seasonal and temporal patterns
           - Emerging threat vectors

        4. INDICATORS OF COMPROMISE (IOCs):
           - Generate relevant IOCs for each threat
           - Provide detection signatures
           - Suggest monitoring strategies
           - Include both technical and behavioral indicators

        5. AI/ML SPECIFIC INTELLIGENCE:
           If AI/ML systems are present:
           - AI-targeted threat actors and campaigns
           - Model-specific attack techniques
           - Prompt injection and adversarial attack trends
           - Data poisoning and supply chain threats

        6. CONTEXTUAL RISK ASSESSMENT:
           - Threat relevance to specific system
           - Likelihood of targeting
           - Current threat activity levels
           - Trending attack patterns

        Return detailed JSON:
        {{
            "threat_intelligence": {{
                "analysis_timestamp": "string",
                "threats_analyzed": int,
                "overall_threat_level": "Critical/High/Medium/Low",
                "key_findings": ["string"],
                "threat_details": [
                    {{
                        "threat_id": "string",
                        "threat_name": "string",
                        "threat_actors": [
                            {{
                                "actor_name": "string",
                                "actor_type": "Nation State/Cybercriminal/Hacktivist/Insider",
                                "sophistication_level": "High/Medium/Low",
                                "primary_motivation": "string",
                                "target_industries": ["string"],
                                "attribution_confidence": "High/Medium/Low",
                                "known_campaigns": ["string"],
                                "typical_ttps": ["string"]
                            }}
                        ],
                        "mitre_mapping": {{
                            "tactics": ["string"],
                            "techniques": [
                                {{
                                    "technique_id": "string",
                                    "technique_name": "string",
                                    "description": "string",
                                    "detection_methods": ["string"],
                                    "mitigation_strategies": ["string"]
                                }}
                            ],
                            "kill_chain_phases": ["string"]
                        }},
                        "iocs": {{
                            "network_indicators": ["string"],
                            "file_indicators": ["string"],
                            "behavioral_indicators": ["string"],
                            "yara_rules": ["string"]
                        }},
                        "threat_context": {{
                            "current_activity_level": "High/Medium/Low",
                            "recent_campaigns": ["string"],
                            "target_likelihood": "High/Medium/Low",
                            "seasonal_patterns": "string",
                            "geographic_relevance": "High/Medium/Low"
                        }},
                        "detection_recommendations": ["string"],
                        "mitigation_priorities": ["string"]
                    }}
                ],
                "industry_threat_profile": {{
                    "top_threats": ["string"],
                    "trending_attack_vectors": ["string"],
                    "sector_specific_risks": ["string"],
                    "regulatory_considerations": ["string"]
                }},
                "ai_ml_threat_landscape": {{
                    "ai_specific_threats": ["string"],
                    "model_attack_techniques": ["string"],
                    "data_targeting_trends": ["string"],
                    "supply_chain_risks": ["string"]
                }},
                "recommendations": {{
                    "immediate_actions": ["string"],
                    "monitoring_priorities": ["string"],
                    "intelligence_gaps": ["string"],
                    "threat_hunting_focus": ["string"]
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(intelligence_prompt)
            return self._parse_intelligence_response(response)
        except Exception as e:
            self.logger.error(f"Gemini threat intelligence failed: {e}")
            return self._fallback_intelligence_analysis(threats)

    async def _mitre_attack_mapping(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Detailed MITRE ATT&CK mapping with Gemini analysis."""

        threats = input_data.get("threats", [])
        system_type = input_data.get("system_type", "Enterprise")

        mitre_prompt = f"""
        You are a MITRE ATT&CK framework expert. Map the identified threats to the MITRE ATT&CK framework.

        THREATS TO MAP:
        {json.dumps(threats, indent=2)}

        SYSTEM TYPE: {system_type}

        Provide comprehensive MITRE ATT&CK analysis:

        1. TACTIC-LEVEL MAPPING:
           - Map each threat to relevant tactics
           - Identify primary and secondary tactics
           - Analyze tactic progression and chains

        2. TECHNIQUE-LEVEL ANALYSIS:
           - Specific techniques for each threat
           - Sub-techniques where applicable
           - Technique variations and alternatives

        3. DETECTION STRATEGIES:
           - Data sources for detection
           - Detection rules and signatures
           - Behavioral analytics approaches
           - Log analysis requirements

        4. MITIGATION MAPPING:
           - Applicable MITRE mitigations
           - Implementation guidance
           - Effectiveness assessment
           - Coverage analysis

        5. THREAT HUNTING GUIDANCE:
           - Hunting hypotheses
           - Investigation playbooks
           - Key artifacts to examine
           - Timeline analysis approaches

        Return JSON:
        {{
            "mitre_mapping": {{
                "framework_version": "string",
                "mapping_confidence": "High/Medium/Low",
                "threats_mapped": int,
                "tactics_covered": ["string"],
                "threat_mappings": [
                    {{
                        "threat_id": "string",
                        "threat_name": "string",
                        "primary_tactic": "string",
                        "tactics": [
                            {{
                                "tactic_id": "string",
                                "tactic_name": "string",
                                "description": "string",
                                "relevance": "Primary/Secondary/Supporting"
                            }}
                        ],
                        "techniques": [
                            {{
                                "technique_id": "string",
                                "technique_name": "string",
                                "sub_techniques": ["string"],
                                "platforms": ["string"],
                                "data_sources": ["string"],
                                "detection_methods": ["string"],
                                "mitigations": [
                                    {{
                                        "mitigation_id": "string",
                                        "mitigation_name": "string",
                                        "description": "string",
                                        "implementation_guidance": "string"
                                    }}
                                ]
                            }}
                        ],
                        "attack_chains": [
                            {{
                                "chain_name": "string",
                                "sequence": ["string"],
                                "description": "string",
                                "detection_points": ["string"]
                            }}
                        ]
                    }}
                ],
                "detection_coverage": {{
                    "data_sources_required": ["string"],
                    "detection_rules": [
                        {{
                            "rule_name": "string",
                            "rule_logic": "string",
                            "data_source": "string",
                            "confidence_level": "High/Medium/Low"
                        }}
                    ],
                    "coverage_gaps": ["string"],
                    "monitoring_recommendations": ["string"]
                }},
                "threat_hunting": {{
                    "hunting_hypotheses": [
                        {{
                            "hypothesis": "string",
                            "techniques_targeted": ["string"],
                            "data_requirements": ["string"],
                            "investigation_steps": ["string"]
                        }}
                    ],
                    "key_artifacts": ["string"],
                    "timeline_indicators": ["string"]
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(mitre_prompt)
            return self._parse_mitre_response(response)
        except Exception as e:
            self.logger.error(f"MITRE mapping failed: {e}")
            return self._fallback_mitre_mapping(threats)

    async def _threat_actor_profiling(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Threat actor profiling and attribution analysis."""

        threats = input_data.get("threats", [])
        indicators = input_data.get("indicators", [])
        context = input_data.get("context", {})

        profiling_prompt = f"""
        You are a threat intelligence analyst specializing in threat actor attribution and profiling.

        THREATS AND INDICATORS:
        Threats: {json.dumps(threats, indent=2)}
        Indicators: {json.dumps(indicators, indent=2)}
        Context: {json.dumps(context, indent=2)}

        Perform comprehensive threat actor profiling:

        1. ACTOR IDENTIFICATION:
           - Identify potential threat actors
           - Analyze behavioral patterns
           - Assess capability indicators
           - Evaluate motivation patterns

        2. ATTRIBUTION ANALYSIS:
           - Technical attribution factors
           - Behavioral attribution patterns
           - Infrastructure analysis
           - Tool and technique preferences

        3. CAPABILITY ASSESSMENT:
           - Technical sophistication level
           - Resource availability indicators
           - Operational security practices
           - Innovation and adaptation patterns

        4. TARGETING PATTERNS:
           - Industry preferences
           - Geographic focus areas
           - Organization size preferences
           - Technology stack targeting

        5. CAMPAIGN CORRELATION:
           - Link to known campaigns
           - Historical activity patterns
           - Evolution of tactics
           - Collaboration indicators

        Return JSON:
        {{
            "threat_actor_profile": {{
                "analysis_confidence": "High/Medium/Low",
                "primary_actors": [
                    {{
                        "actor_name": "string",
                        "actor_aliases": ["string"],
                        "actor_type": "Nation State/Cybercriminal/Hacktivist/Insider/Unknown",
                        "suspected_origin": "string",
                        "first_observed": "string",
                        "last_observed": "string",
                        "attribution_confidence": "High/Medium/Low",
                        "capabilities": {{
                            "sophistication_level": "Advanced/Intermediate/Basic",
                            "technical_skills": ["string"],
                            "resource_level": "High/Medium/Low",
                            "operational_security": "Excellent/Good/Poor"
                        }},
                        "motivations": {{
                            "primary_motivation": "string",
                            "secondary_motivations": ["string"],
                            "target_objectives": ["string"]
                        }},
                        "targeting_patterns": {{
                            "preferred_industries": ["string"],
                            "geographic_focus": ["string"],
                            "organization_types": ["string"],
                            "technology_preferences": ["string"]
                        }},
                        "ttps": {{
                            "preferred_tactics": ["string"],
                            "signature_techniques": ["string"],
                            "tools_used": ["string"],
                            "infrastructure_patterns": ["string"]
                        }},
                        "known_campaigns": [
                            {{
                                "campaign_name": "string",
                                "timeframe": "string",
                                "targets": ["string"],
                                "objectives": "string"
                            }}
                        ],
                        "attribution_indicators": [
                            {{
                                "indicator_type": "Technical/Behavioral/Linguistic",
                                "indicator_value": "string",
                                "confidence": "High/Medium/Low",
                                "uniqueness": "Unique/Common/Generic"
                            }}
                        ]
                    }}
                ],
                "alternative_attributions": [
                    {{
                        "actor_name": "string",
                        "likelihood": "High/Medium/Low",
                        "reasoning": "string"
                    }}
                ],
                "attribution_challenges": ["string"],
                "recommended_monitoring": ["string"],
                "intelligence_gaps": ["string"]
            }}
        }}
        """

        try:
            response = await self._call_gemini(profiling_prompt)
            return self._parse_profiling_response(response)
        except Exception as e:
            self.logger.error(f"Threat actor profiling failed: {e}")
            return self._fallback_actor_profiling()

    async def _campaign_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Campaign analysis and tracking."""

        threats = input_data.get("threats", [])
        timeline = input_data.get("timeline", {})
        indicators = input_data.get("indicators", [])

        campaign_prompt = f"""
        You are a threat intelligence analyst specializing in campaign analysis and tracking.

        THREAT DATA:
        Threats: {json.dumps(threats, indent=2)}
        Timeline: {json.dumps(timeline, indent=2)}
        Indicators: {json.dumps(indicators, indent=2)}

        Analyze potential threat campaigns:

        1. CAMPAIGN IDENTIFICATION:
           - Detect campaign patterns
           - Analyze temporal clustering
           - Identify common indicators
           - Assess campaign coherence

        2. CAMPAIGN CHARACTERISTICS:
           - Objectives and goals
           - Target selection criteria
           - Attack methodology
           - Timeline and phases

        3. EVOLUTION ANALYSIS:
           - Tactical evolution
           - Tool progression
           - Infrastructure changes
           - Operational improvements

        4. IMPACT ASSESSMENT:
           - Geographic spread
           - Industry impact
           - Victim profiling
           - Damage assessment

        5. PREDICTIVE ANALYSIS:
           - Future targeting predictions
           - Likely evolution patterns
           - Seasonal considerations
           - Expansion possibilities

        Return JSON:
        {{
            "campaign_analysis": {{
                "campaigns_identified": int,
                "analysis_confidence": "High/Medium/Low",
                "campaigns": [
                    {{
                        "campaign_name": "string",
                        "campaign_id": "string",
                        "status": "Active/Dormant/Concluded",
                        "confidence_level": "High/Medium/Low",
                        "timeframe": {{
                            "first_observed": "string",
                            "last_observed": "string",
                            "peak_activity": "string",
                            "duration_days": int
                        }},
                        "objectives": {{
                            "primary_objective": "string",
                            "secondary_objectives": ["string"],
                            "success_indicators": ["string"]
                        }},
                        "targeting": {{
                            "target_industries": ["string"],
                            "target_geographies": ["string"],
                            "target_types": ["string"],
                            "selection_criteria": "string"
                        }},
                        "methodology": {{
                            "attack_phases": [
                                {{
                                    "phase_name": "string",
                                    "description": "string",
                                    "techniques_used": ["string"],
                                    "duration": "string"
                                }}
                            ],
                            "signature_ttps": ["string"],
                            "tools_deployed": ["string"],
                            "infrastructure_pattern": "string"
                        }},
                        "evolution": {{
                            "tactical_changes": ["string"],
                            "tool_updates": ["string"],
                            "evasion_improvements": ["string"],
                            "adaptation_triggers": ["string"]
                        }},
                        "impact": {{
                            "estimated_victims": int,
                            "geographic_spread": ["string"],
                            "industry_impact": ["string"],
                            "damage_assessment": "string"
                        }},
                        "indicators": {{
                            "campaign_indicators": ["string"],
                            "shared_infrastructure": ["string"],
                            "common_malware": ["string"],
                            "behavioral_patterns": ["string"]
                        }},
                        "related_campaigns": [
                            {{
                                "campaign_name": "string",
                                "relationship_type": "Predecessor/Successor/Parallel/Variant",
                                "relationship_confidence": "High/Medium/Low"
                            }}
                        ]
                    }}
                ],
                "cross_campaign_analysis": {{
                    "common_patterns": ["string"],
                    "shared_resources": ["string"],
                    "coordination_indicators": ["string"],
                    "actor_relationships": ["string"]
                }},
                "predictions": {{
                    "likely_targets": ["string"],
                    "expected_evolution": ["string"],
                    "timing_predictions": ["string"],
                    "countermeasure_recommendations": ["string"]
                }},
                "monitoring_recommendations": ["string"]
            }}
        }}
        """

        try:
            response = await self._call_gemini(campaign_prompt)
            return self._parse_campaign_response(response)
        except Exception as e:
            self.logger.error(f"Campaign analysis failed: {e}")
            return self._fallback_campaign_analysis()

    async def _threat_landscape_assessment(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Comprehensive threat landscape assessment."""

        context = input_data.get("context", {})
        timeframe = input_data.get("timeframe", "current")
        focus_areas = input_data.get("focus_areas", [])

        landscape_prompt = f"""
        You are a strategic threat intelligence analyst. Assess the current threat landscape.

        ANALYSIS CONTEXT:
        {json.dumps(context, indent=2)}

        TIMEFRAME: {timeframe}
        FOCUS AREAS: {', '.join(focus_areas)}

        Provide comprehensive threat landscape assessment:

        1. CURRENT THREAT ENVIRONMENT:
           - Dominant threat actors
           - Trending attack techniques
           - Emerging threat vectors
           - Geopolitical influences

        2. INDUSTRY-SPECIFIC ANALYSIS:
           - Sector threat trends
           - Regulatory landscape impacts
           - Technology adoption risks
           - Supply chain considerations

        3. AI/ML THREAT LANDSCAPE:
           - AI-specific threats and trends
           - LLM security challenges
           - Model supply chain risks
           - Emerging AI attack vectors

        4. GEOGRAPHIC CONSIDERATIONS:
           - Regional threat variations
           - Jurisdictional challenges
           - Cross-border threats
           - Regulatory differences

        5. FUTURE OUTLOOK:
           - Emerging threat predictions
           - Technology impact assessment
           - Threat evolution forecasts
           - Strategic recommendations

        Return JSON:
        {{
            "threat_landscape": {{
                "assessment_date": "string",
                "scope": "string",
                "overall_risk_level": "Critical/High/Medium/Low",
                "key_findings": ["string"],
                "current_environment": {{
                    "dominant_actors": [
                        {{
                            "actor_name": "string",
                            "activity_level": "High/Medium/Low",
                            "primary_targets": ["string"],
                            "key_campaigns": ["string"]
                        }}
                    ],
                    "trending_techniques": [
                        {{
                            "technique_name": "string",
                            "trend_direction": "Rising/Stable/Declining",
                            "adoption_rate": "string",
                            "impact_level": "High/Medium/Low"
                        }}
                    ],
                    "emerging_vectors": [
                        {{
                            "vector_name": "string",
                            "maturity_level": "Experimental/Developing/Established",
                            "threat_level": "High/Medium/Low",
                            "first_observed": "string"
                        }}
                    ],
                    "geopolitical_factors": ["string"]
                }},
                "industry_analysis": {{
                    "sector_trends": [
                        {{
                            "industry": "string",
                            "risk_level": "Critical/High/Medium/Low",
                            "key_threats": ["string"],
                            "regulatory_impacts": ["string"]
                        }}
                    ],
                    "technology_risks": [
                        {{
                            "technology": "string",
                            "adoption_stage": "string",
                            "security_maturity": "High/Medium/Low",
                            "key_risks": ["string"]
                        }}
                    ],
                    "supply_chain_risks": ["string"]
                }},
                "ai_ml_landscape": {{
                    "ai_threat_trends": [
                        {{
                            "threat_type": "string",
                            "prevalence": "High/Medium/Low",
                            "sophistication": "Advanced/Intermediate/Basic",
                            "impact_potential": "High/Medium/Low"
                        }}
                    ],
                    "llm_specific_risks": ["string"],
                    "model_supply_chain": ["string"],
                    "emerging_ai_vectors": ["string"]
                }},
                "geographic_analysis": [
                    {{
                        "region": "string",
                        "threat_level": "Critical/High/Medium/Low",
                        "primary_actors": ["string"],
                        "regional_factors": ["string"],
                        "regulatory_environment": "string"
                    }}
                ],
                "future_outlook": {{
                    "short_term_predictions": ["string"],
                    "long_term_forecasts": ["string"],
                    "technology_impacts": ["string"],
                    "wild_card_scenarios": ["string"]
                }},
                "strategic_recommendations": [
                    {{
                        "recommendation": "string",
                        "priority": "High/Medium/Low",
                        "timeframe": "string",
                        "rationale": "string"
                    }}
                ],
                "monitoring_priorities": ["string"]
            }}
        }}
        """

        try:
            response = await self._call_gemini(landscape_prompt)
            return self._parse_landscape_response(response)
        except Exception as e:
            self.logger.error(f"Threat landscape assessment failed: {e}")
            return self._fallback_landscape_assessment()

    async def _call_gemini(self, prompt: str) -> str:
        """Call Gemini API with the given prompt."""
        try:
            response = await self.model.generate_content_async(prompt)
            return response.text
        except Exception as e:
            self.logger.error(f"Gemini API call failed: {e}")
            raise AgentError(f"Gemini API error: {e}")

    def _parse_intelligence_response(self, response: str) -> Dict[str, Any]:
        """Parse Gemini intelligence response."""
        return self._parse_json_response(response, self._create_default_intelligence_response)

    def _parse_mitre_response(self, response: str) -> Dict[str, Any]:
        """Parse MITRE mapping response."""
        return self._parse_json_response(response, self._create_default_mitre_response)

    def _parse_profiling_response(self, response: str) -> Dict[str, Any]:
        """Parse threat actor profiling response."""
        return self._parse_json_response(response, self._create_default_profiling_response)

    def _parse_campaign_response(self, response: str) -> Dict[str, Any]:
        """Parse campaign analysis response."""
        return self._parse_json_response(response, self._create_default_campaign_response)

    def _parse_landscape_response(self, response: str) -> Dict[str, Any]:
        """Parse threat landscape response."""
        return self._parse_json_response(response, self._create_default_landscape_response)

    def _parse_json_response(self, response: str, fallback_func) -> Dict[str, Any]:
        """Generic JSON response parser with fallback."""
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
            self.logger.warning(f"Failed to parse response: {e}")
            return fallback_func()

    # Fallback methods
    def _fallback_intelligence_analysis(self, threats: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Fallback intelligence analysis."""
        return {
            "threat_intelligence": {
                "overall_threat_level": "Medium",
                "key_findings": ["Detailed intelligence analysis unavailable"],
                "recommendations": {
                    "immediate_actions": ["Review threat intelligence sources"]
                }
            }
        }

    def _fallback_mitre_mapping(self, threats: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Fallback MITRE mapping."""
        return {
            "mitre_mapping": {
                "mapping_confidence": "Low",
                "threats_mapped": len(threats),
                "threat_mappings": [],
                "detection_coverage": {
                    "coverage_gaps": ["Detailed MITRE mapping unavailable"]
                }
            }
        }

    def _fallback_actor_profiling(self) -> Dict[str, Any]:
        """Fallback threat actor profiling."""
        return {
            "threat_actor_profile": {
                "analysis_confidence": "Low",
                "primary_actors": [],
                "attribution_challenges": ["Detailed actor profiling unavailable"]
            }
        }

    def _fallback_campaign_analysis(self) -> Dict[str, Any]:
        """Fallback campaign analysis."""
        return {
            "campaign_analysis": {
                "campaigns_identified": 0,
                "analysis_confidence": "Low",
                "campaigns": [],
                "monitoring_recommendations": ["Detailed campaign analysis unavailable"]
            }
        }

    def _fallback_landscape_assessment(self) -> Dict[str, Any]:
        """Fallback landscape assessment."""
        return {
            "threat_landscape": {
                "overall_risk_level": "Medium",
                "key_findings": ["Detailed landscape assessment unavailable"],
                "strategic_recommendations": [
                    {
                        "recommendation": "Review threat landscape sources",
                        "priority": "Medium"
                    }
                ]
            }
        }

    # Default response creators
    def _create_default_intelligence_response(self) -> Dict[str, Any]:
        """Create default intelligence response."""
        return {
            "threat_intelligence": {
                "overall_threat_level": "Unknown",
                "key_findings": ["Analysis unavailable"]
            }
        }

    def _create_default_mitre_response(self) -> Dict[str, Any]:
        """Create default MITRE response."""
        return {
            "mitre_mapping": {
                "mapping_confidence": "Low",
                "threat_mappings": []
            }
        }

    def _create_default_profiling_response(self) -> Dict[str, Any]:
        """Create default profiling response."""
        return {
            "threat_actor_profile": {
                "analysis_confidence": "Low",
                "primary_actors": []
            }
        }

    def _create_default_campaign_response(self) -> Dict[str, Any]:
        """Create default campaign response."""
        return {
            "campaign_analysis": {
                "campaigns_identified": 0,
                "campaigns": []
            }
        }

    def _create_default_landscape_response(self) -> Dict[str, Any]:
        """Create default landscape response."""
        return {
            "threat_landscape": {
                "overall_risk_level": "Unknown",
                "key_findings": []
            }
        }

    def _initialize_tools(self) -> None:
        """Initialize Gemini threat intelligence tools and capabilities."""
        self.logger.info(
            "Initializing Gemini threat intelligence capabilities")
        # Gemini agents use the AI model directly, no additional tools needed
        pass
