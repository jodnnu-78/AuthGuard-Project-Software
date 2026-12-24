"""Add recovery email settings and verification tokens.

Revision ID: c4d5e6f7a901
Revises: a25f5b109d62
Create Date: 2026-12-17

"""
from alembic import op
import sqlalchemy as sa


revision = 'c4d5e6f7a901'
down_revision = 'a25f5b109d62'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('user', sa.Column('recovery_email', sa.String(length=254), nullable=True))
    op.add_column('user', sa.Column('recovery_email_verified', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_index(op.f('ix_user_recovery_email'), 'user', ['recovery_email'], unique=True)
    op.create_table(
        'recovery_email_verification',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('pending_email', sa.String(length=254), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.Integer(), nullable=False),
        sa.Column('expires_at', sa.Integer(), nullable=False),
        sa.Column('used_at', sa.Integer(), nullable=True),
        sa.Column('revoked_at', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['user.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_recovery_email_verification_expires_at'), 'recovery_email_verification', ['expires_at'], unique=False)
    op.create_index(op.f('ix_recovery_email_verification_token_hash'), 'recovery_email_verification', ['token_hash'], unique=True)
    op.create_index(op.f('ix_recovery_email_verification_user_id'), 'recovery_email_verification', ['user_id'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_recovery_email_verification_user_id'), table_name='recovery_email_verification')
    op.drop_index(op.f('ix_recovery_email_verification_token_hash'), table_name='recovery_email_verification')
    op.drop_index(op.f('ix_recovery_email_verification_expires_at'), table_name='recovery_email_verification')
    op.drop_table('recovery_email_verification')
    op.drop_index(op.f('ix_user_recovery_email'), table_name='user')
    op.drop_column('user', 'recovery_email_verified')
    op.drop_column('user', 'recovery_email')
