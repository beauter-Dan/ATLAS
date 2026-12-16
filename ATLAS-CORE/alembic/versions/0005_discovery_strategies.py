"""discovery strategies: invariants, test accounts, advisories, workflow models, hypothesis strategy/outcome

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-11 09:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

STRATEGIES = ('rule', 'configuration', 'cross_layer', 'state_machine', 'historical', 'known_vulnerability', 'differential', 'manual')


def _ts():
    return sa.Column('created_at', sa.DateTime(timezone=True), nullable=False)


def upgrade() -> None:
    op.create_table('invariants',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('assessment_id', sa.String(length=36), nullable=False),
        sa.Column('key', sa.String(length=300), nullable=False),
        sa.Column('statement', sa.Text(), nullable=False),
        sa.Column('category', sa.String(length=30), nullable=False),
        sa.Column('subject', sa.String(length=300), nullable=False),
        sa.Column('state', sa.String(length=15), nullable=False),
        sa.Column('basis_evidence_ids', sa.JSON(), nullable=False),
        sa.Column('result_evidence_ids', sa.JSON(), nullable=False),
        sa.Column('rationale', sa.Text(), nullable=False),
        sa.Column('origin', sa.String(length=30), nullable=False),
        sa.Column('resolved_by', sa.String(length=36), nullable=True),
        sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
        _ts(),
        sa.CheckConstraint("state IN ('untested', 'holds', 'violated', 'inconclusive')", name='ck_invariants_state'),
        sa.CheckConstraint("category IN ('authentication', 'authorization_ownership', 'data_exposure', 'state_machine', 'consistency')", name='ck_invariants_category'),
        sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('assessment_id', 'key'))
    with op.batch_alter_table('invariants') as b:
        b.create_index('ix_invariants_assessment_id', ['assessment_id'], unique=False)

    op.create_table('test_accounts',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('assessment_id', sa.String(length=36), nullable=False),
        sa.Column('label', sa.String(length=60), nullable=False),
        sa.Column('kind', sa.String(length=10), nullable=False),
        sa.Column('credential_name', sa.String(length=100), nullable=True),
        sa.Column('credential_encrypted', sa.Text(), nullable=False),
        sa.Column('owns_resources', sa.JSON(), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('created_by', sa.String(length=36), nullable=True),
        _ts(),
        sa.CheckConstraint("kind IN ('bearer', 'cookie', 'header')", name='ck_test_accounts_kind'),
        sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('assessment_id', 'label'))
    with op.batch_alter_table('test_accounts') as b:
        b.create_index('ix_test_accounts_assessment_id', ['assessment_id'], unique=False)

    op.create_table('advisories',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('advisory_id', sa.String(length=100), nullable=False),
        sa.Column('product', sa.String(length=200), nullable=False),
        sa.Column('ranges', sa.JSON(), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(length=10), nullable=True),
        sa.Column('conditions', sa.Text(), nullable=False),
        sa.Column('reference', sa.String(length=500), nullable=False),
        sa.Column('source', sa.String(length=100), nullable=False),
        sa.Column('imported_by', sa.String(length=36), nullable=True),
        _ts(),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('advisory_id', 'product'))
    with op.batch_alter_table('advisories') as b:
        b.create_index('ix_advisories_product', ['product'], unique=False)

    op.create_table('workflow_models',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('assessment_id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('states', sa.JSON(), nullable=False),
        sa.Column('transitions', sa.JSON(), nullable=False),
        sa.Column('created_by', sa.String(length=36), nullable=True),
        _ts(),
        sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('assessment_id', 'name'))
    with op.batch_alter_table('workflow_models') as b:
        b.create_index('ix_workflow_models_assessment_id', ['assessment_id'], unique=False)

    with op.batch_alter_table('hypotheses') as b:
        b.add_column(sa.Column('strategy', sa.String(length=25), nullable=False, server_default='rule'))
        b.add_column(sa.Column('contradicting_evidence_ids', sa.JSON(), nullable=False, server_default='[]'))
        b.add_column(sa.Column('outcome', sa.String(length=15), nullable=True))
        b.add_column(sa.Column('outcome_rationale', sa.Text(), nullable=False, server_default=''))
        b.add_column(sa.Column('invariant_id', sa.String(length=36), nullable=True))
        b.create_foreign_key('fk_hypotheses_invariant_id', 'invariants', ['invariant_id'], ['id'], ondelete='SET NULL')
        b.create_index('ix_hypotheses_invariant_id', ['invariant_id'], unique=False)
        b.create_check_constraint('ck_hypotheses_strategy', "strategy IN (" + ", ".join(repr(x) for x in STRATEGIES) + ")")
        b.create_check_constraint('ck_hypotheses_outcome', "outcome IS NULL OR outcome IN ('confirmed', 'disproven', 'inconclusive')")

    with op.batch_alter_table('experiments') as b:
        b.drop_constraint('ck_experiments_experiment_type', type_='check')
        b.create_check_constraint('ck_experiments_experiment_type', "experiment_type IN ('http_status_check', 'header_review', 'access_differential')")


def downgrade() -> None:
    op.execute("DELETE FROM experiments WHERE experiment_type = 'access_differential'")      # the old constraint cannot hold them
    with op.batch_alter_table('experiments') as b:
        b.drop_constraint('ck_experiments_experiment_type', type_='check')
        b.create_check_constraint('ck_experiments_experiment_type', "experiment_type IN ('http_status_check', 'header_review')")
    with op.batch_alter_table('hypotheses') as b:
        b.drop_constraint('ck_hypotheses_outcome', type_='check')
        b.drop_constraint('ck_hypotheses_strategy', type_='check')
        b.drop_index('ix_hypotheses_invariant_id')
        b.drop_constraint('fk_hypotheses_invariant_id', type_='foreignkey')
        for c in ('invariant_id', 'outcome_rationale', 'outcome', 'contradicting_evidence_ids', 'strategy'):
            b.drop_column(c)
    for t in ('workflow_models', 'advisories', 'test_accounts', 'invariants'):
        op.drop_table(t)
