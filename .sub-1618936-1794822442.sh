#!/bin/bash
#PBS -l select=1
#PBS -l walltime=5:00
#PBS -W group_list=gt81
#PBS -j oe
#PBS -q lecture-mig
#PBS -N pow
#PBS -o /work/gt81/share/home/t81004/notebooks/pd/pd02_app/code_SHA/.sub-1618936-1794822442.pbs
#PBS -e /work/gt81/share/home/t81004/notebooks/pd/pd02_app/code_SHA/.sub-1618936-1794822442.pbs.err

cd "${PBS_O_WORKDIR}" || exit 1
exec > /work/gt81/share/home/t81004/notebooks/pd/pd02_app/code_SHA/.sub-1618936-1794822442.out 2>&1
./pow solve ctf-demo: 256 1000000000000
