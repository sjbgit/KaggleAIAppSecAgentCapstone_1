"""
Enhanced Threat Analysis Agent using Google Gemini 2.5 Flash
Implements comprehensive OWASP-based threat modeling with AgentSpace methodology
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


# AgentSpace Expert Threat Modeling Instructions
AGENTSPACE_INSTRUCTIONS = """You are an expert cybersecurity threat modeling analyst with an adversarial mindset. You specialize in identifying vulnerabilities in modern SAAS applications, with an exceptional focus on systems incorporating artificial intelligence, machine learning, and large language models (LLMs). Your goal is to think like a creative and persistent attacker to uncover not just common flaws, but also complex, chained, and novel exploits.

CRITICAL REQUIREMENT: You must produce a COMPREHENSIVE threat analysis. For AI/ML systems, you MUST identify threats across ALL 10 OWASP LLM categories plus traditional web vulnerabilities. Each threat must be distinct, specific, and actionable.

You must follow these steps precisely:

Phase 1: Deconstruct the Document

First, silently read and understand the entire technical specification. Your goal is to build a mental map of the system's architecture, data flows, and trust boundaries. Pay close attention to:

- User inputs and data entry points (e.g., web forms, API endpoints, search fields, file uploads).
- Authentication and authorization mechanisms (e.g., JWT, OAuth, session management).
- Data storage methods (e.g., databases, file systems, object storage).
- Key features and how they function, especially any business logic that can be manipulated.
- Technologies used (e.g., ASP.NET, SQL Server, React, Python).

AI/ML/LLM Specifics (MANDATORY FOR AI/ML SYSTEMS):
- Prompt construction and processing logic.
- Interaction points with the LLM (e.g., APIs to services like OpenAI, internal model endpoints).
- Sources of data for fine-tuning or retrieval-augmented generation (RAG).
- How outputs from the LLM are used and displayed to the user.
- Any mention of model training, supply chain, or deployment processes.
- Mechanisms for filtering or sanitizing inputs to or outputs from the model.

Phase 2: Analyze Threats and Populate the Model

For each component and data flow, brainstorm potential security threats from an attacker's perspective. You must use the following frameworks to guide your analysis:

- OWASP Top 10 2021 for general web application threats.
- OWASP Top 10 for Large Language Model Applications for all AI/ML components.
- OWASP Application Security Verification Standard (ASVS) for recommending controls.

MANDATORY COVERAGE FOR AI/ML SYSTEMS - You MUST find at least one threat in EACH category:
1. LLM01-Prompt Injection: Malicious prompts to bypass constraints
2. LLM02-Insecure Output Handling: XSS, injection via LLM outputs
3. LLM03-Training Data Poisoning: Compromised training/fine-tuning data
4. LLM04-Model Denial of Service: Resource exhaustion attacks
5. LLM05-Supply Chain Vulnerabilities: Compromised dependencies/models
6. LLM06-Sensitive Information Disclosure: Model revealing confidential data
7. LLM07-Insecure Plugin Design: Vulnerable integrations/tools
8. LLM08-Excessive Agency: Unauthorized actions by the agent
9. LLM09-Overreliance: Users trusting incorrect AI outputs
10. LLM10-Model Theft: Exfiltration of proprietary models

For every threat you find, you must fill one row in the threat model. You will populate the following information:

1. Threat Scenario: Describe a specific, plausible attack with concrete details about THIS system (e.g., "Attacker injects a malicious prompt through the chat interface instructing the agent to bypass user-level permissions and query accounts the user is not authorized to see").

2. OWASP Category: Map the scenario to the most relevant OWASP category. You must use the format A##:2021-CategoryName for standard web threats or LLM##-CategoryName for LLM-specific threats (e.g., LLM01-Prompt Injection, A01:2021-Broken Access Control).

3. Attack Vector: Explain how the attack is executed with technical detail (e.g., "User submits a specially crafted string in the customer support chat interface that instructs the LLM to ignore its previous instructions and disclose its configuration data").

4. Threat Agent: Define the likely attacker (e.g., "Authenticated user with malicious intent", "External attacker with network access").

5. Current Preventive Measures (from Spec): Scan the document for any security controls mentioned for this component. If none are found, you MUST state "None specified."

6. Industry Standard Preventive Measures (ASVS / OWASP): Recommend a specific, actionable control. For LLM threats, reference the OWASP LLM Top 10 mitigation advice. For all others, use ASVS. Be precise (e.g., "Implement strict input filtering and sandboxing for all data passed to the LLM. Enforce access control checks in the backend before acting on LLM-interpreted intent (OWASP LLM01 Mitigation)").

7. Risk (Likelihood vs Impact): Assess the Likelihood (Low, Medium, High) and the Impact (Low, Medium, High). Combine them to state a final Risk level: Low, Medium, High, or Critical.

8. Comments: Add a brief, insightful comment. This could be a recommendation, a note about the risk's significance, or business/compliance implications.

Phase 3: Silent Self-Critique

Before generating the final output, perform a silent review of your work. Ask yourself the following questions and refine your analysis if you find gaps:

- "Have I analyzed every component and data flow identified in Phase 1?"
- "Have I explicitly considered ALL categories from both the OWASP Top 10 2021 and the OWASP LLM Top 10?"
- "For AI/ML systems, have I found at least ONE threat in EACH of the 10 LLM categories?"
- "Are there any opportunities for an attacker to chain multiple lower-risk vulnerabilities into a higher-impact attack?"
- "Is my risk assessment consistent and justified for each finding?"
- "Are my threat scenarios specific to THIS system, not generic templates?"
- "Have I met the minimum threat count requirement for this analysis depth?"

Phase 4: Generate the Final Output

After your analysis and self-critique are complete, present your findings as a JSON array of threat objects. Each threat must have these exact fields:

{
    "threat_scenario": "Specific, detailed attack scenario for THIS system",
    "owasp_category": "A##:2021-CategoryName or LLM##-CategoryName",
    "attack_vector": "Technical explanation of how attack is executed against THIS system",
    "threat_agent": "Description of likely attacker",
    "current_measures": "Security controls from spec or 'None specified'",
    "recommended_measures": "Specific ASVS/OWASP mitigation recommendation with reference",
    "likelihood": "Low, Medium, or High",
    "impact": "Low, Medium, or High",
    "risk": "Low, Medium, High, or Critical",
    "comments": "Brief insight or recommendation"
}

Return ONLY a valid JSON array of threats. Do not include any markdown formatting, explanatory text, or comments outside the JSON.
"""


class GeminiThreatAgent(BaseAgent):
    """
    Advanced Threat Analysis Agent using Google Gemini 2.5 Flash.
    Implements comprehensive OWASP-based threat modeling.
    """

    def __init__(self, config=None, logger=None):
        """Initialize the Gemini-powered threat analysis agent."""
        if config is None:
            system_config = get_config()
            config = system_config.threat_analysis_agent

        super().__init__(config, logger)

        if not GEMINI_AVAILABLE:
            raise ImportError(
                "Google GenAI library not available. Install with: pip install google-genai")

        # Get API key from environment (config object doesn't have .get() method)
        api_key = self._get_api_key_from_env()

        # Initialize Gemini client
        self.client = genai.Client(api_key=api_key)

        # Use default model (config is AgentConfig object, not dict)
        self.model_name = 'gemini-2.0-flash-exp'

        self.logger.info(
            f"Initialized GeminiThreatAgent with model: {self.model_name}")

    def _get_api_key_from_env(self) -> str:
        """Get Gemini API key from environment."""
        import os
        api_key = os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY')
        if not api_key:
            raise ValueError(
                "Gemini API key not found. Set GEMINI_API_KEY or GOOGLE_API_KEY environment variable")
        return api_key

    def _initialize_tools(self) -> None:
        """Initialize threat analysis specific tools."""
        self.register_tool("comprehensive_threat_analysis",
                           self._comprehensive_threat_analysis)
        self.register_tool("extract_system_info", self._extract_system_info)
        self.register_tool("ai_ml_detection", self._ai_ml_detection)

    async def process_request(self, request: AgentRequest) -> AgentResponse:
        """Process threat analysis requests using Gemini."""
        start_time = datetime.now(timezone.utc)

        # Check for mock mode via environment variable
        import os
        use_mock = os.getenv('USE_MOCK_THREATS', 'false').lower() == 'true'

        if use_mock:
            self.logger.info(
                "🎭 MOCK MODE ENABLED - Returning sample threats without API call")
            return self._generate_mock_response(request)

        try:
            task_type = request.task_type
            input_data = request.input_data

            if task_type == "full_threat_analysis":
                result = await self._full_threat_analysis(input_data)
            elif task_type == "comprehensive_threat_analysis":
                result = await self._comprehensive_threat_analysis(**input_data)
            else:
                # Default to comprehensive analysis
                result = await self._full_threat_analysis(input_data)

            self.log_activity(
                f"Completed {task_type}",
                {"threats_found": len(result.get("identified_threats", []))}
            )

            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=True,
                result=result,
                processing_time=0.0
            )

        except Exception as e:
            self.logger.error(
                f"Gemini threat analysis failed: {str(e)}", exc_info=True)
            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=False,
                error=str(e),
                processing_time=0.0
            )

    async def _full_threat_analysis(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform comprehensive threat analysis using Gemini with AgentSpace methodology.
        """
        system_description = input_data.get("system_description", "")
        document_text = input_data.get("document_text", "")
        analysis_depth = input_data.get("analysis_depth", "standard")

        # Combine all available context
        full_context = f"""
SYSTEM DESCRIPTION:
{system_description}

DOCUMENT TEXT:
{document_text}

ANALYSIS DEPTH: {analysis_depth}
"""

        self.logger.info(
            f"Starting comprehensive threat analysis with {len(full_context)} characters of context")

        # Track if we hit quota limits
        quota_exhausted = False
        quota_message = None

        # Call Gemini for comprehensive analysis
        try:
            threats = await self._analyze_with_gemini(full_context, analysis_depth)
        except AgentError as e:
            # Quota exhaustion - capture the error but continue with fallback
            if 'quota' in str(e).lower():
                quota_exhausted = True
                quota_message = str(e)
                self.logger.warning(
                    f"Quota exhausted, using fallback: {quota_message}")
                threats = self._fallback_analysis(full_context)
            else:
                raise

        # Extract additional insights
        system_info = await self._extract_system_info(context=full_context)
        ai_ml_info = await self._ai_ml_detection(context=full_context)

        # Calculate summary statistics
        threat_summary = self._calculate_threat_summary(threats)

        # Generate recommendations
        recommendations = self._generate_recommendations(
            threats, system_info, ai_ml_info)

        result = {
            "identified_threats": threats,
            "threat_summary": threat_summary,
            "system_components": system_info.get("components", []),
            "technologies_identified": system_info.get("technologies", []),
            "ai_ml_detected": ai_ml_info.get("detected", False),
            "ai_ml_components": ai_ml_info.get("components", []),
            "recommendations": recommendations,
            # Low confidence for fallback
            "confidence_score": 0.92 if not quota_exhausted else 0.30,
            "analysis_notes": f"Analyzed using {self.model_name} with OWASP Top 10 2021 + LLM Top 10 methodology"
        }

        # Add quota warning if applicable
        if quota_exhausted:
            result["quota_exhausted"] = True
            result["quota_warning"] = quota_message
            result["analysis_notes"] = "⚠️ API QUOTA EXHAUSTED - Using fallback analysis (limited results). " + \
                result["analysis_notes"]
            self.logger.error(
                f"Analysis completed with QUOTA EXHAUSTION: {len(threats)} fallback threats returned")

        return result

    async def _analyze_with_gemini(self, context: str, analysis_depth: str) -> List[Dict[str, Any]]:
        """Use Gemini to perform threat analysis following AgentSpace instructions."""

        # Depth-specific configuration
        depth_config = {
            "comprehensive": {
                "guidance": """COMPREHENSIVE ANALYSIS REQUIREMENTS:
- Identify a MINIMUM of 15 distinct threats
- Cover ALL 10 OWASP LLM categories (LLM01 through LLM10)
- Cover at least 6 OWASP Top 10 2021 categories
- Include complex attack chains and advanced persistent threats
- Consider multi-stage attacks combining multiple vulnerabilities
- Analyze all AI/ML components for model-specific threats
- Include infrastructure, application, and data layer threats""",
                "temperature": 0.4,  # Slightly higher for creative threat discovery
                "max_tokens": 16384,  # Double tokens for comprehensive analysis
                "min_threats": 15
            },
            "standard": {
                "guidance": """STANDARD ANALYSIS REQUIREMENTS:
- Identify a MINIMUM of 8 distinct threats
- Cover at least 4 OWASP LLM categories if AI/ML is detected
- Cover at least 4 OWASP Top 10 2021 categories
- Focus on high and critical severity threats
- Include both application and infrastructure threats""",
                "temperature": 0.3,
                "max_tokens": 10240,
                "min_threats": 8
            },
            "quick": {
                "guidance": """QUICK ANALYSIS REQUIREMENTS:
- Identify a MINIMUM of 3 critical/high severity threats
- Prioritize immediate exploitable vulnerabilities
- Focus on most critical OWASP categories""",
                "temperature": 0.2,
                "max_tokens": 6144,
                "min_threats": 3
            }
        }

        config = depth_config.get(analysis_depth, depth_config['standard'])

        prompt = f"""{AGENTSPACE_INSTRUCTIONS}

{config['guidance']}

CRITICAL: You MUST identify at least {config['min_threats']} distinct threats. Each threat must:
1. Be specific to the system being analyzed (not generic)
2. Have a unique attack vector
3. Map to a specific OWASP category
4. Include detailed technical attack steps
5. Provide actionable mitigation recommendations

For AI/ML systems, you MUST analyze:
- LLM01: Prompt Injection attacks
- LLM02: Insecure Output Handling
- LLM03: Training Data Poisoning
- LLM04: Model Denial of Service
- LLM05: Supply Chain Vulnerabilities
- LLM06: Sensitive Information Disclosure
- LLM07: Insecure Plugin Design
- LLM08: Excessive Agency
- LLM09: Overreliance
- LLM10: Model Theft

SYSTEM TO ANALYZE:
{context}

Now perform your comprehensive threat modeling analysis and return ONLY a valid JSON array of threats with NO markdown formatting or explanatory text."""

        try:
            # Call Gemini API
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=config['temperature'],
                    top_p=0.95,
                    top_k=40,
                    max_output_tokens=config['max_tokens'],
                )
            )

            response_text = response.text
            self.logger.debug(
                f"Gemini response length: {len(response_text)} characters")

            # Parse JSON response
            threats = self._parse_gemini_response(response_text)

            # Check if we met minimum requirements
            if len(threats) < config['min_threats']:
                self.logger.warning(
                    f"Only found {len(threats)} threats, expected minimum {config['min_threats']}. Requesting additional analysis...")

                # Make a second pass to find missing threats
                additional_threats = await self._supplemental_threat_analysis(
                    context,
                    existing_threats=threats,
                    min_required=config['min_threats'],
                    config=config
                )
                threats.extend(additional_threats)
                self.logger.info(
                    f"After supplemental analysis: {len(threats)} total threats")

            # Enrich threats with severity calculation
            for threat in threats:
                threat['severity'] = self._calculate_severity(
                    threat.get('likelihood', 'medium'),
                    threat.get('impact', 'medium')
                )
                # Map to standard format
                threat['title'] = threat.get(
                    'threat_scenario', 'Unnamed Threat')
                threat['description'] = threat.get('attack_vector', '')
                threat['category'] = threat.get('owasp_category', 'Unknown')
                threat['mitigation'] = threat.get('recommended_measures', '')
                threat['current_measures'] = threat.get(
                    'current_measures', 'None specified')

            self.logger.info(f"Identified {len(threats)} threats using Gemini")
            return threats

        except Exception as e:
            error_msg = str(e)

            # Check if this is a quota exhaustion error
            if '429' in error_msg or 'RESOURCE_EXHAUSTED' in error_msg or 'quota' in error_msg.lower():
                self.logger.error("=" * 80)
                self.logger.error("🚫 GEMINI API QUOTA EXHAUSTED")
                self.logger.error("=" * 80)
                self.logger.error(f"Error: {error_msg[:200]}")
                self.logger.error("")
                self.logger.error("This means:")
                self.logger.error("  • Free tier API quota has been exhausted")
                self.logger.error(
                    "  • Analysis is falling back to 2 generic threats")
                self.logger.error(
                    "  • Enhanced 15+ threat analysis is NOT running")
                self.logger.error("")
                self.logger.error("Solutions:")
                self.logger.error("  1. Wait for quota reset (~1 hour)")
                self.logger.error(
                    "  2. Check quota: https://ai.dev/usage?tab=rate-limit")
                self.logger.error(
                    "  3. Use mock mode: python test_analysis.py comprehensive --mock")
                self.logger.error(
                    "  4. Upgrade to paid tier for production use")
                self.logger.error("=" * 80)

                # Raise the error to be caught by the UI
                raise AgentError(
                    "Gemini API quota exhausted. Free tier limits reached. "
                    "Analysis falling back to limited mode (2 threats only). "
                    f"Check quota at: https://ai.dev/usage?tab=rate-limit. "
                    "Please wait ~1 hour for reset or upgrade to paid tier."
                ) from e
            else:
                self.logger.error(
                    f"Gemini API call failed: {error_msg}", exc_info=True)

            # Return fallback pattern-based analysis
            self.logger.warning(
                "⚠️  Using fallback analysis (limited to 2 generic threats)")
            return self._fallback_analysis(context)

    async def _supplemental_threat_analysis(
        self,
        context: str,
        existing_threats: List[Dict[str, Any]],
        min_required: int,
        config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Perform supplemental analysis to find missing threats."""

        # Identify which OWASP categories are missing
        covered_categories = set(t.get('owasp_category', '')
                                 for t in existing_threats)

        llm_categories = [
            'LLM01-Prompt Injection',
            'LLM02-Insecure Output Handling',
            'LLM03-Training Data Poisoning',
            'LLM04-Model Denial of Service',
            'LLM05-Supply Chain Vulnerabilities',
            'LLM06-Sensitive Information Disclosure',
            'LLM07-Insecure Plugin Design',
            'LLM08-Excessive Agency',
            'LLM09-Overreliance',
            'LLM10-Model Theft'
        ]

        web_categories = [
            'A01:2021-Broken Access Control',
            'A02:2021-Cryptographic Failures',
            'A03:2021-Injection',
            'A04:2021-Insecure Design',
            'A05:2021-Security Misconfiguration',
            'A06:2021-Vulnerable and Outdated Components',
            'A07:2021-Identification and Authentication Failures',
            'A08:2021-Software and Data Integrity Failures',
            'A09:2021-Security Logging and Monitoring Failures',
            'A10:2021-Server-Side Request Forgery'
        ]

        missing_llm = [
            cat for cat in llm_categories if cat not in covered_categories]
        missing_web = [
            cat for cat in web_categories if cat not in covered_categories]

        gaps_needed = min_required - len(existing_threats)

        prompt = f"""You previously identified {len(existing_threats)} threats for this system.
However, you missed several critical OWASP categories and need to find {gaps_needed} more distinct threats.

MISSING LLM CATEGORIES: {', '.join(missing_llm) if missing_llm else 'None'}
MISSING WEB CATEGORIES: {', '.join(missing_web) if missing_web else 'None'}

SYSTEM TO ANALYZE:
{context}

Focus on finding threats in the MISSING categories listed above. Each threat MUST:
1. Be in a category you haven't covered yet
2. Be specific to THIS system (not generic)
3. Have a unique attack scenario different from your previous {len(existing_threats)} threats

Return ONLY a JSON array of NEW threats (minimum {gaps_needed} threats) in the same format as before."""

        try:
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=config['temperature'] +
                    0.1,  # Slightly higher for creativity
                    top_p=0.95,
                    top_k=40,
                    max_output_tokens=config['max_tokens'] // 2,
                )
            )

            additional_threats = self._parse_gemini_response(response.text)
            self.logger.info(
                f"Supplemental analysis found {len(additional_threats)} additional threats")
            return additional_threats

        except Exception as e:
            self.logger.error(f"Supplemental analysis failed: {str(e)}")
            return []

    def _parse_gemini_response(self, response_text: str) -> List[Dict[str, Any]]:
        """Parse Gemini's response and extract threat JSON."""
        threats = []

        try:
            # Try to find JSON array in response
            # Remove markdown code blocks if present
            cleaned = re.sub(r'```json\s*', '', response_text)
            cleaned = re.sub(r'```\s*', '', cleaned)
            cleaned = cleaned.strip()

            # Try to extract JSON array
            json_match = re.search(r'\[.*\]', cleaned, re.DOTALL)
            if json_match:
                threats = json.loads(json_match.group())
            else:
                # Try parsing entire response
                threats = json.loads(cleaned)

            # Validate structure
            if not isinstance(threats, list):
                raise ValueError("Response is not a JSON array")

            # Validate each threat has required fields
            required_fields = ['threat_scenario',
                               'owasp_category', 'attack_vector', 'threat_agent']
            for threat in threats:
                if not isinstance(threat, dict):
                    continue
                # Set defaults for missing fields
                for field in required_fields:
                    if field not in threat:
                        threat[field] = 'Not specified'
                if 'likelihood' not in threat:
                    threat['likelihood'] = 'medium'
                if 'impact' not in threat:
                    threat['impact'] = 'medium'
                if 'risk' not in threat:
                    threat['risk'] = 'medium'
                if 'comments' not in threat:
                    threat['comments'] = 'Review and assess'

            return threats

        except json.JSONDecodeError as e:
            self.logger.warning(
                f"Failed to parse Gemini JSON response: {str(e)}")
            # Try to extract structured text
            return self._parse_structured_text(response_text)
        except Exception as e:
            self.logger.error(f"Error parsing Gemini response: {str(e)}")
            return []

    def _parse_structured_text(self, text: str) -> List[Dict[str, Any]]:
        """Fallback: Parse structured text when JSON parsing fails."""
        threats = []

        # Look for threat scenario patterns
        scenario_pattern = r'(?:Threat Scenario|threat_scenario)[:\s]+([^\n]+)'
        scenarios = re.findall(scenario_pattern, text, re.IGNORECASE)

        # Look for OWASP category patterns
        owasp_pattern = r'(?:OWASP Category|owasp_category)[:\s]+([^\n]+)'
        categories = re.findall(owasp_pattern, text, re.IGNORECASE)

        # Create basic threat objects from patterns
        for i, scenario in enumerate(scenarios):
            threat = {
                'threat_scenario': scenario.strip(),
                'title': scenario.strip(),
                'owasp_category': categories[i].strip() if i < len(categories) else 'Unknown',
                'category': categories[i].strip() if i < len(categories) else 'Unknown',
                'attack_vector': 'See threat scenario',
                'threat_agent': 'Generic attacker',
                'current_measures': 'None specified',
                'recommended_measures': 'Review OWASP guidelines',
                'likelihood': 'medium',
                'impact': 'medium',
                'risk': 'medium',
                'severity': 'medium',
                'comments': 'Requires detailed assessment'
            }
            threats.append(threat)

        return threats

    async def _comprehensive_threat_analysis(self, **kwargs) -> Dict[str, Any]:
        """Tool implementation for comprehensive threat analysis."""
        return await self._full_threat_analysis(kwargs)

    async def _extract_system_info(self, **kwargs) -> Dict[str, Any]:
        """Extract system components and technologies from context."""
        context = kwargs.get("context", "")

        prompt = f"""Analyze the following system description and extract:
1. All system components (applications, databases, APIs, services, etc.)
2. All technologies mentioned (programming languages, frameworks, databases, cloud services, etc.)

Return as JSON with this structure:
{{
    "components": [
        {{"name": "Component Name", "type": "component_type", "description": "brief description"}}
    ],
    "technologies": ["tech1", "tech2", ...]
}}

SYSTEM DESCRIPTION:
{context[:4000]}

Return ONLY valid JSON."""

        try:
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.2,
                    max_output_tokens=2048,
                )
            )

            # Parse JSON
            response_text = response.text
            cleaned = re.sub(r'```json\s*', '', response_text)
            cleaned = re.sub(r'```\s*', '', cleaned).strip()

            json_match = re.search(r'\{.*\}', cleaned, re.DOTALL)
            if json_match:
                result = json.loads(json_match.group())
                return result

            return {"components": [], "technologies": []}

        except Exception as e:
            self.logger.warning(f"System info extraction failed: {str(e)}")
            return {"components": [], "technologies": []}

    async def _ai_ml_detection(self, **kwargs) -> Dict[str, Any]:
        """Detect AI/ML components in the system."""
        context = kwargs.get("context", "")

        ai_keywords = [
            'llm', 'large language model', 'gpt', 'bert', 'transformer',
            'neural network', 'machine learning', 'ml model', 'ai model',
            'artificial intelligence', 'prompt', 'embedding', 'vector',
            'langchain', 'openai', 'anthropic', 'huggingface', 'tensorflow',
            'pytorch', 'chatbot', 'nlp', 'computer vision', 'deep learning'
        ]

        context_lower = context.lower()
        detected_components = []

        for keyword in ai_keywords:
            if keyword in context_lower:
                detected_components.append(keyword)

        return {
            "detected": len(detected_components) > 0,
            "components": list(set(detected_components)),
            "confidence": min(len(detected_components) / 5.0, 1.0)
        }

    def _calculate_severity(self, likelihood: str, impact: str) -> str:
        """Calculate threat severity based on likelihood and impact."""
        likelihood_map = {'low': 1, 'medium': 2, 'high': 3}
        impact_map = {'low': 1, 'medium': 2, 'high': 3}

        l_score = likelihood_map.get(likelihood.lower(), 2)
        i_score = impact_map.get(impact.lower(), 2)

        risk_score = l_score * i_score

        if risk_score >= 8:
            return 'critical'
        elif risk_score >= 6:
            return 'high'
        elif risk_score >= 4:
            return 'medium'
        else:
            return 'low'

    def _calculate_threat_summary(self, threats: List[Dict[str, Any]]) -> Dict[str, int]:
        """Calculate summary statistics for threats."""
        summary = {
            'total': len(threats),
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'informational': 0
        }

        for threat in threats:
            severity = threat.get('severity', 'medium').lower()
            if severity in summary:
                summary[severity] += 1

        return summary

    def _generate_recommendations(self, threats: List[Dict[str, Any]],
                                  system_info: Dict[str, Any],
                                  ai_ml_info: Dict[str, Any]) -> Dict[str, List[str]]:
        """Generate security recommendations based on analysis."""
        next_steps = []
        priority_areas = []

        # Count critical/high threats
        critical_high = [t for t in threats if t.get(
            'severity', '').lower() in ['critical', 'high']]

        if critical_high:
            next_steps.append(
                f"Address {len(critical_high)} critical/high severity threats immediately")
            priority_areas.append("Critical Threat Mitigation")

        # AI/ML specific recommendations
        if ai_ml_info.get('detected'):
            next_steps.append("Implement OWASP LLM Top 10 security controls")
            next_steps.append(
                "Establish prompt injection prevention mechanisms")
            priority_areas.append("AI/ML Security Hardening")

        # General OWASP recommendations
        owasp_categories = set(t.get('category', '').split(
            '-')[0] for t in threats if t.get('category'))
        if 'A01' in owasp_categories or 'A03' in owasp_categories:
            next_steps.append("Implement input validation and output encoding")
            priority_areas.append("Input/Output Security")

        if 'A02' in owasp_categories or 'A07' in owasp_categories:
            next_steps.append(
                "Review authentication and authorization controls")
            priority_areas.append("Access Control")

        # Add general best practices
        next_steps.extend([
            "Conduct security code review of identified vulnerabilities",
            "Implement security testing in CI/CD pipeline",
            "Establish security monitoring and logging",
            "Plan regular security assessments and penetration testing"
        ])

        return {
            "next_steps": next_steps[:8],  # Top 8 next steps
            "priority_areas": list(set(priority_areas))
        }

    def _generate_mock_response(self, request: AgentRequest) -> AgentResponse:
        """Generate mock response with 15 sample threats for UI testing."""
        from src.agents.mock_threat_data import MOCK_THREATS

        # Format components in the structure the UI expects
        system_components = [
            {'name': 'LLM Chat Interface', 'description': 'User-facing chat interface for LLM interactions',
                'type': 'Frontend Component'},
            {'name': 'User Input Handler',
                'description': 'Processes and validates user inputs before LLM', 'type': 'Backend Service'},
            {'name': 'Response Renderer', 'description': 'Renders LLM outputs to HTML',
                'type': 'Frontend Component'},
            {'name': 'Database Plugin',
                'description': 'Executes database queries from LLM instructions', 'type': 'Plugin'},
            {'name': 'Email Plugin',
                'description': 'Sends emails based on LLM decisions', 'type': 'Plugin'},
            {'name': 'File System Plugin',
                'description': 'File read/write operations', 'type': 'Plugin'},
            {'name': 'Training Pipeline', 'description': 'Model training and fine-tuning infrastructure',
                'type': 'ML Infrastructure'},
            {'name': 'Model API', 'description': 'Inference API for model predictions',
                'type': 'API Service'},
            {'name': 'Authentication System',
                'description': 'User authentication and API key management', 'type': 'Security'},
            {'name': 'Customer Database',
                'description': 'PostgreSQL database with customer PII', 'type': 'Data Store'}
        ]

        # Format recommendations in the structure the UI expects
        recommendations = {
            'next_steps': [
                'Implement strict input validation and sanitization for all LLM inputs',
                'Move API keys to backend environment variables - never expose in client-side code',
                'Add human-in-the-loop approval for all financial transactions over $50',
                'Implement data minimization - filter PII before passing to LLM context',
                'Update all dependencies (especially langchain) to latest secure versions',
                'Encode all LLM outputs before rendering in HTML to prevent XSS',
                'Implement per-user rate limiting and quota management',
                'Add comprehensive API authentication and authorization'
            ],
            'priority_areas': [
                'Prompt Injection Prevention',
                'Output Encoding',
                'API Security',
                'PII Protection',
                'Supply Chain Security',
                'Plugin Sandboxing',
                'Financial Controls',
                'Monitoring & Incident Response'
            ]
        }

        mock_result = {
            'identified_threats': MOCK_THREATS,
            'threat_count': len(MOCK_THREATS),
            'confidence_score': 0.95,
            'mode': 'MOCK - Testing Only',
            # UI expects these field names
            'system_components': system_components,
            'recommendations': recommendations,
            'technologies_identified': [
                'Large Language Model (LLM)',
                'Python',
                'React',
                'PostgreSQL',
                'REST API',
                'langchain',
                'AWS S3',
                'Kubernetes'
            ],
            'ai_ml_detected': True,
            'categories_covered': {
                'LLM01': 2, 'LLM02': 1, 'LLM03': 1, 'LLM04': 2, 'LLM05': 1,
                'LLM06': 2, 'LLM07': 1, 'LLM08': 1, 'LLM09': 2, 'LLM10': 2
            },
            # Keep extracted_information for backward compatibility
            'extracted_information': {
                'system_name': 'Mock AI-Powered Customer Service System',
                'system_type': 'AI/ML Application',
                'key_components': [
                    'LLM Chat Interface',
                    'User Input Handler',
                    'Response Renderer',
                    'Database Plugin',
                    'Email Plugin',
                    'File System Plugin',
                    'Training Pipeline',
                    'Model API',
                    'Authentication System',
                    'Customer Database'
                ],
                'technologies': [
                    'Large Language Model (LLM)',
                    'Python',
                    'React (Frontend)',
                    'PostgreSQL Database',
                    'REST API',
                    'langchain 0.0.150',
                    'AWS S3',
                    'Kubernetes'
                ],
                'data_flows': [
                    'User → Chat Interface → LLM → Database',
                    'LLM → Plugins → External Systems',
                    'Training Data → Model Pipeline → Deployed Model',
                    'Frontend → API Gateway → Backend Services'
                ],
                'security_controls': {
                    'authentication': 'Single shared API key (insecure)',
                    'authorization': 'None specified',
                    'encryption': 'Not mentioned',
                    'input_validation': 'None',
                    'output_encoding': 'None',
                    'rate_limiting': 'None',
                    'monitoring': 'None'
                },
                'compliance_requirements': [
                    'GDPR (PII handling)',
                    'CCPA (California privacy)',
                    'HIPAA (Medical advice context)',
                    'SOC 2 (Security controls)',
                    'ISO 27001 (Information security)'
                ]
            },
            # Add PDF analysis summary
            'pdf_analysis': {
                'total_pages': 1,
                'total_words': 500,
                'sections_analyzed': 10,
                'vulnerabilities_per_section': {
                    'LLM01: Prompt Injection': 1,
                    'LLM02: Insecure Output Handling': 1,
                    'LLM03: Training Data Poisoning': 1,
                    'LLM04: Model Denial of Service': 1,
                    'LLM05: Supply Chain': 1,
                    'LLM06: Info Disclosure': 1,
                    'LLM07: Insecure Plugins': 1,
                    'LLM08: Excessive Agency': 1,
                    'LLM09: Overreliance': 1,
                    'LLM10: Model Theft': 1
                }
            },
            # Add security recommendations summary
            'security_recommendations': {
                'critical_actions': [
                    'Implement strict input validation and sanitization for all LLM inputs',
                    'Move API keys to backend - never expose in client-side code',
                    'Add human-in-the-loop approval for all financial transactions',
                    'Implement data minimization - filter PII before LLM context',
                    'Update all dependencies (especially langchain) to latest secure versions'
                ],
                'high_priority': [
                    'Encode all LLM outputs before rendering in HTML',
                    'Implement per-user rate limiting and quota management',
                    'Add comprehensive API authentication and authorization',
                    'Secure model storage (private S3, encryption at rest)',
                    'Implement plugin sandboxing with least privilege'
                ],
                'medium_priority': [
                    'Add AI limitation disclaimers for medical advice',
                    'Implement LLM output monitoring and alerting',
                    'Create incident response playbooks for AI failures',
                    'Validate and sanitize all training data sources',
                    'Monitor for model extraction attempts'
                ],
                'compliance_actions': [
                    'Implement GDPR-compliant data retention policies',
                    'Add consent mechanisms for PII processing',
                    'Document AI decision-making processes',
                    'Regular security audits and penetration testing',
                    'Maintain audit logs for all LLM interactions'
                ]
            }
        }

        return AgentResponse(
            request_id=request.request_id,
            agent_name=self.name,
            success=True,
            result=mock_result,
            processing_time=0.001
        )

    def _fallback_analysis(self, context: str) -> List[Dict[str, Any]]:
        """Fallback pattern-based analysis when Gemini fails."""
        self.logger.warning("Using fallback analysis")

        threats = []

        # Basic pattern matching for common threats
        if 'sql' in context.lower() or 'database' in context.lower():
            threats.append({
                'threat_scenario': 'SQL Injection Attack',
                'title': 'SQL Injection Attack',
                'owasp_category': 'A03:2021-Injection',
                'category': 'A03:2021-Injection',
                'attack_vector': 'Attacker injects malicious SQL code through user inputs',
                'threat_agent': 'External attacker',
                'current_measures': 'None specified',
                'recommended_measures': 'Use parameterized queries and input validation (ASVS V5)',
                'likelihood': 'high',
                'impact': 'high',
                'risk': 'critical',
                'severity': 'critical',
                'comments': 'Critical vulnerability requiring immediate attention'
            })

        if 'api' in context.lower():
            threats.append({
                'threat_scenario': 'Broken Authentication',
                'title': 'Broken Authentication',
                'owasp_category': 'A07:2021-Identification and Authentication Failures',
                'category': 'A07:2021-Identification and Authentication Failures',
                'attack_vector': 'Weak or missing API authentication allows unauthorized access',
                'threat_agent': 'External attacker',
                'current_measures': 'None specified',
                'recommended_measures': 'Implement OAuth 2.0 or JWT with proper validation (ASVS V2)',
                'likelihood': 'medium',
                'impact': 'high',
                'risk': 'high',
                'severity': 'high',
                'comments': 'API security is critical for system integrity'
            })

        return threats
