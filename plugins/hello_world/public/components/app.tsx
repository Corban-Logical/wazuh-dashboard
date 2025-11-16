import React, { useState, useEffect } from 'react';
import {
  EuiCard,
  EuiIcon,
  EuiFlexGroup,
  EuiFlexItem,
  EuiPanel,
  EuiTitle,
  EuiSpacer,
  EuiLoadingChart,
  EuiText,
  EuiStat,
  EuiHealth
} from '@elastic/eui';
import { CoreStart } from '../../../src/core/public';
import { DataPublicPluginStart } from '../../../src/plugins/data/public';

interface VulnerabilitySeverityData {
  severity: string;
  count: number;
}

interface SwixViewAppProps {
  http: CoreStart['http'];
  data?: DataPublicPluginStart;
}

export const SwixViewApp: React.FC<SwixViewAppProps> = ({ http, data }) => {
  const [vulnerabilityData, setVulnerabilityData] = useState<VulnerabilitySeverityData[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);

  // Calculate total for percentages
  const total = vulnerabilityData.reduce((sum, item) => sum + item.count, 0);

  useEffect(() => {
    fetchVulnerabilityData();
  }, []);

  const fetchVulnerabilityData = async () => {
    try {
      setLoading(true);
      setError(null);

      // Use the OpenSearch API directly
      const response = await http.post('/api/console/proxy', {
        query: {
          path: 'wazuh-states-vulnerabilities-*/_search',
          method: 'POST'
        },
        body: JSON.stringify({
          size: 0,
          aggs: {
            severity_counts: {
              terms: {
                field: 'vulnerability.severity',
                size: 10,
                order: { _count: 'desc' }
              }
            }
          }
        })
      });

      // Parse the aggregation results
      const buckets = response?.aggregations?.severity_counts?.buckets || [];
      const data = buckets.map((bucket: any) => ({
        severity: bucket.key,
        count: bucket.doc_count
      }));

      setVulnerabilityData(data);
    } catch (err: any) {
      console.error('Error fetching vulnerability data:', err);
      setError(err.message || 'Failed to fetch vulnerability data');
    } finally {
      setLoading(false);
    }
  };

  // Color mapping for severity levels with Wazuh-style colors
  const getSeverityColor = (severity: string): string => {
    const severityLower = severity.toLowerCase();
    switch (severityLower) {
      case 'critical':
        return '#BD271E';
      case 'high':
        return '#F5A700';
      case 'medium':
        return '#FEC514';
      case 'low':
        return '#54B399';
      case '-':
        return '#98A2B3';
      default:
        return '#98A2B3';
    }
  };

  // Get lighter color for hover
  const getHoverColor = (severity: string): string => {
    const severityLower = severity.toLowerCase();
    switch (severityLower) {
      case 'critical':
        return '#E3514A';
      case 'high':
        return '#FFC444';
      case 'medium':
        return '#FFD666';
      case 'low':
        return '#7DD5C3';
      case '-':
        return '#B8C1CC';
      default:
        return '#B8C1CC';
    }
  };

  // Prepare data for chart with angles
  const chartData = vulnerabilityData.map((item, index) => {
    const percentage = total > 0 ? (item.count / total) * 100 : 0;
    const angle = (percentage / 100) * 360;
    
    const startAngle = vulnerabilityData
      .slice(0, index)
      .reduce((acc, d) => acc + ((d.count / total) * 360), 0);
    
    return {
      ...item,
      percentage,
      angle,
      startAngle,
      endAngle: startAngle + angle,
      color: getSeverityColor(item.severity),
      hoverColor: getHoverColor(item.severity)
    };
  });

  return (
    <>
      <EuiFlexGroup gutterSize="l">
        <EuiFlexItem>
          <EuiCard
            icon={<EuiIcon size="xxl" type="dashboardApp" />}
            title="Dashboards"
            description="Example of a card's description. Stick to one or two sentences."
            onClick={() => {}}
            betaBadgeProps={{
              label: 'Beta',
              tooltipContent:
                'This module is not GA. Please help us by reporting any bugs.',
            }}
          />
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiCard
            icon={<EuiIcon size="xxl" type="monitoringApp" />}
            title="Monitoring"
            description="Example of a card's description. Stick to one or two sentences."
            betaBadgeProps={{
              label: 'Accent',
              tooltipContent:
                'You can change the badge color using betaBadgeProps.color.',
            }}
            onClick={() => {}}
          />
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiCard
            icon={<EuiIcon size="xxl" type="lensApp" />}
            title="Lens"
            isDisabled
            description="Disabled cards can have active links using EuiBetaBadge."
            betaBadgeProps={{
              href: 'http://www.elastic.co/subscriptions',
              target: '_blank',
              label: 'Basic',
              tooltipContent:
                'Disabled cards with still clickable badges will stay hollow.',
            }}
            onClick={() => {}}
          />
        </EuiFlexItem>
      </EuiFlexGroup>

      <EuiSpacer size="l" />

      <EuiPanel paddingSize="l" hasBorder>
        <EuiFlexGroup alignItems="center" gutterSize="m">
          <EuiFlexItem grow={false}>
            <EuiIcon type="securityApp" size="l" />
          </EuiFlexItem>
          <EuiFlexItem>
            <EuiTitle size="m">
              <h2>Vulnerabilities by Severity</h2>
            </EuiTitle>
          </EuiFlexItem>
        </EuiFlexGroup>
        <EuiSpacer size="m" />

        {loading && (
          <div style={{ textAlign: 'center', padding: '60px 40px' }}>
            <EuiLoadingChart size="xl" mono />
            <EuiSpacer size="m" />
            <EuiText color="subdued" size="s">Loading vulnerability data...</EuiText>
          </div>
        )}

        {error && (
          <EuiText color="danger">
            <p><strong>Error:</strong> {error}</p>
          </EuiText>
        )}

        {!loading && !error && vulnerabilityData.length > 0 && (
          <>
            {/* Stats Row */}
            <EuiFlexGroup gutterSize="l" style={{ marginBottom: '24px' }}>
              {chartData.slice(0, 4).map((item, index) => (
                <EuiFlexItem key={index}>
                  <EuiPanel color="subdued" paddingSize="m" hasShadow={false}>
                    <EuiStat
                      title={item.count.toLocaleString()}
                      description={
                        <EuiHealth color={item.color}>
                          {item.severity === '-' ? 'Unknown' : item.severity}
                        </EuiHealth>
                      }
                      titleSize="m"
                      textAlign="center"
                    />
                  </EuiPanel>
                </EuiFlexItem>
              ))}
            </EuiFlexGroup>

            {/* Chart Row */}
            <EuiFlexGroup gutterSize="xl" alignItems="center" justifyContent="center">
              <EuiFlexItem grow={false}>
                <div style={{ position: 'relative', width: '380px', height: '380px' }}>
                  <svg
                    viewBox="0 0 400 400"
                    style={{ width: '100%', height: '100%', filter: 'drop-shadow(0 2px 4px rgba(0,0,0,0.1))' }}
                  >
                    {/* Background circle */}
                    <circle
                      cx="200"
                      cy="200"
                      r="152"
                      fill="none"
                      stroke="rgba(255,255,255,0.05)"
                      strokeWidth="2"
                    />
                    
                    {/* Pie slices */}
                    {chartData.map((item, index) => {
                      const centerX = 200;
                      const centerY = 200;
                      const outerRadius = hoveredIndex === index ? 157 : 150;
                      const innerRadius = 0;

                      const startRad = (item.startAngle - 90) * (Math.PI / 180);
                      const endRad = (item.endAngle - 90) * (Math.PI / 180);

                      const x1 = centerX + outerRadius * Math.cos(startRad);
                      const y1 = centerY + outerRadius * Math.sin(startRad);
                      const x2 = centerX + outerRadius * Math.cos(endRad);
                      const y2 = centerY + outerRadius * Math.sin(endRad);

                      const largeArc = item.angle > 180 ? 1 : 0;

                      const pathData = `
                        M ${centerX} ${centerY}
                        L ${x1} ${y1}
                        A ${outerRadius} ${outerRadius} 0 ${largeArc} 1 ${x2} ${y2}
                        Z
                      `;

                      // Calculate label position
                      const labelAngle = item.startAngle + item.angle / 2;
                      const labelRad = (labelAngle - 90) * (Math.PI / 180);
                      const labelRadius = 95;
                      const labelX = centerX + labelRadius * Math.cos(labelRad);
                      const labelY = centerY + labelRadius * Math.sin(labelRad);

                      return (
                        <g key={index}>
                          <path
                            d={pathData}
                            fill={hoveredIndex === index ? item.hoverColor : item.color}
                            stroke="#1A1B20"
                            strokeWidth="3"
                            style={{
                              cursor: 'pointer',
                              transition: 'all 0.25s cubic-bezier(0.4, 0, 0.2, 1)',
                              transformOrigin: '200px 200px'
                            }}
                            onMouseEnter={() => setHoveredIndex(index)}
                            onMouseLeave={() => setHoveredIndex(null)}
                          />
                          {/* Percentage label */}
                          {item.percentage > 5 && (
                            <text
                              x={labelX}
                              y={labelY}
                              textAnchor="middle"
                              dominantBaseline="middle"
                              fill="#FFF"
                              fontSize="18"
                              fontWeight="700"
                              style={{
                                pointerEvents: 'none',
                                textShadow: '0 2px 4px rgba(0,0,0,0.6)',
                                fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
                              }}
                            >
                              {item.percentage.toFixed(0)}%
                            </text>
                          )}
                        </g>
                      );
                    })}

                    {/* Center circle with total */}
                    <circle cx="200" cy="200" r="65" fill="rgba(26, 27, 32, 0.9)" />
                    <text
                      x="200"
                      y="190"
                      textAnchor="middle"
                      fill="#DFE5EF"
                      fontSize="13"
                      fontWeight="500"
                      style={{ fontFamily: 'Inter, sans-serif' }}
                    >
                      Total
                    </text>
                    <text
                      x="200"
                      y="215"
                      textAnchor="middle"
                      fill="#FFF"
                      fontSize="28"
                      fontWeight="700"
                      style={{ fontFamily: 'Inter, sans-serif' }}
                    >
                      {total.toLocaleString()}
                    </text>
                  </svg>

                  {/* Hover tooltip */}
                  {hoveredIndex !== null && (
                    <div
                      style={{
                        position: 'absolute',
                        top: '50%',
                        left: '50%',
                        transform: 'translate(-50%, -180px)',
                        backgroundColor: 'rgba(26, 27, 32, 0.95)',
                        border: '1px solid rgba(52, 55, 65, 0.8)',
                        borderRadius: '8px',
                        padding: '12px 16px',
                        pointerEvents: 'none',
                        boxShadow: '0 8px 16px rgba(0,0,0,0.4)',
                        zIndex: 1000,
                        backdropFilter: 'blur(8px)',
                        minWidth: '160px'
                      }}
                    >
                      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
                        <EuiFlexItem grow={false}>
                          <div
                            style={{
                              width: '12px',
                              height: '12px',
                              backgroundColor: chartData[hoveredIndex].color,
                              borderRadius: '50%',
                              border: '2px solid rgba(255,255,255,0.3)'
                            }}
                          />
                        </EuiFlexItem>
                        <EuiFlexItem>
                          <EuiText size="s" style={{ color: '#FFF', fontWeight: 600, margin: 0 }}>
                            {chartData[hoveredIndex].severity === '-' ? 'Unknown' : chartData[hoveredIndex].severity}
                          </EuiText>
                        </EuiFlexItem>
                      </EuiFlexGroup>
                      <EuiSpacer size="xs" />
                      <EuiText size="s" style={{ color: '#98A2B3', margin: 0 }}>
                        {chartData[hoveredIndex].count.toLocaleString()} vulnerabilities
                      </EuiText>
                      <EuiText size="xs" style={{ color: '#98A2B3', margin: 0 }}>
                        ({chartData[hoveredIndex].percentage.toFixed(1)}% of total)
                      </EuiText>
                    </div>
                  )}
                </div>
              </EuiFlexItem>

              <EuiFlexItem grow={false} style={{ maxWidth: '280px' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  <EuiTitle size="xxs">
                    <h4 style={{ margin: 0, color: '#98A2B3', textTransform: 'uppercase', letterSpacing: '0.5px', fontSize: '11px' }}>
                      Severity Distribution
                    </h4>
                  </EuiTitle>
                  <EuiSpacer size="s" />
                  {chartData.map((item, index) => (
                    <div
                      key={index}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '12px',
                        padding: '10px 12px',
                        borderRadius: '6px',
                        backgroundColor: hoveredIndex === index ? 'rgba(255,255,255,0.08)' : 'rgba(255,255,255,0.03)',
                        cursor: 'pointer',
                        transition: 'all 0.2s ease',
                        border: '1px solid ' + (hoveredIndex === index ? 'rgba(255,255,255,0.12)' : 'transparent')
                      }}
                      onMouseEnter={() => setHoveredIndex(index)}
                      onMouseLeave={() => setHoveredIndex(null)}
                    >
                      <div
                        style={{
                          width: '16px',
                          height: '16px',
                          backgroundColor: item.color,
                          borderRadius: '4px',
                          flexShrink: 0,
                          boxShadow: '0 2px 4px rgba(0,0,0,0.2)',
                          border: '2px solid rgba(255,255,255,0.1)'
                        }}
                      />
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <EuiText size="s" style={{ margin: 0, fontWeight: 600, color: '#DFE5EF' }}>
                          {item.severity === '-' ? 'Unknown' : item.severity}
                        </EuiText>
                        <EuiText size="xs" style={{ margin: 0, color: '#98A2B3' }}>
                          {item.count.toLocaleString()} ({item.percentage.toFixed(1)}%)
                        </EuiText>
                      </div>
                    </div>
                  ))}
                </div>
              </EuiFlexItem>
            </EuiFlexGroup>
          </>
        )}

        {!loading && !error && vulnerabilityData.length === 0 && (
          <div style={{ textAlign: 'center', padding: '60px 40px' }}>
            <EuiIcon type="warning" size="xl" color="subdued" />
            <EuiSpacer size="m" />
            <EuiText color="subdued">
              <p>No vulnerability data found in the index</p>
            </EuiText>
          </div>
        )}
      </EuiPanel>
    </>
  );
};